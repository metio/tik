#!/bin/sh
# SPDX-FileCopyrightText: The tik Authors
# SPDX-License-Identifier: 0BSD
#
# Build tik's two native binaries over one core (ADR 0048): target/tik,
# the CLI (tik.main.cli), and target/tik-server, the server
# (tik.main.server), each from its own uberjar, plus target/tik.jar, the
# portable uberjar of tik.main that runs every verb of both on any JDK.
# Run with the toolchain .breto.edn names: breto run sh dev/build-native.sh
#
# Each binary is its own image because the build initializes every
# Clojure namespace its jar holds, and a loaded namespace is reachable
# from Clojure's namespace table: an image built from one jar of both
# would carry the server's listener in the CLI. Both name one build, the
# commit TIK_BUILD_COMMIT (default: git's HEAD, else "dev") and the
# digest of the kernel sources, which tik-server checks before it starts
# a tik child.
#
# The result links only glibc dynamically, so it runs on any glibc distro
# with no JVM and no babashka. The build needs a static zlib (libz.a, in
# zlib1g-dev on Debian and Ubuntu), which GraalVM does not ship. Alpine
# users run the uberjar with babashka instead.
#
# JSSE reads the TLS named groups when the image is built and ignores
# -Djdk.tls.namedGroups at run time, so the list every connection of a
# binary offers is fixed here: the ML-KEM hybrids first, then classical
# groups for a peer that has no hybrid. tik.tls-groups reports a run-time
# list that differs.
#
# TIK_MAIN builds one image of another entry point instead, under
# TIK_TARGET (default target) as tik; dev/measure_split.clj builds its
# images this way. TIK_LINK=dynamic links zlib dynamically for a host
# without libz.a. Further arguments go to native-image.
set -eu
cd "$(dirname "$0")/.."

TIK_BUILD_COMMIT=${TIK_BUILD_COMMIT:-$(git rev-parse HEAD 2>/dev/null || echo dev)}
export TIK_BUILD_COMMIT
tls_groups=SecP384r1MLKEM1024,X25519MLKEM768,x25519,secp384r1,secp256r1,secp521r1
link="--static-nolibc"
if [ "${TIK_LINK:-static}" = dynamic ]; then link=""; fi

# image <main> <dir> <name> [native-image args…]: the uberjar of <main>
# under <dir>, then its native image <name> beside it.
image() {
  main=$1 dir=$2 name=$3
  shift 3
  echo "==> uberjar (tools.build) for ${main}"
  clojure -T:build uber :main "${main}" :target "\"${dir}\""
  echo "==> native-image ${name}"
  # shellcheck disable=SC2086 # $link is one flag or none
  native-image \
    -jar "${dir}/tik.jar" \
    -o "${dir}/${name}" \
    $link \
    --no-fallback \
    --install-exit-handlers \
    --enable-http --enable-https \
    --enable-native-access=ALL-UNNAMED \
    -Djdk.tls.namedGroups="${tls_groups}" \
    -march=compatibility \
    --features=clj_easy.graal_build_time.InitClojureClasses \
    --initialize-at-build-time=com.fasterxml.jackson \
    -J-Xmx6g \
    "$@"
}

if [ -n "${TIK_MAIN:-}" ]; then
  target=${TIK_TARGET:-target}
  image "${TIK_MAIN}" "${target}" tik "$@"
  echo "==> built:"
  ls -lh "${target}/tik"
  exit 0
fi

echo "==> build ${TIK_BUILD_COMMIT}"
# The uberjar build empties its target directory, so the portable jar
# comes first and each image builds in a directory of its own under it.
echo "==> uberjar (tools.build) for tik.main"
clojure -T:build uber :main tik.main :target '"target"'
image tik.main.cli target/cli tik "$@"
image tik.main.server target/server tik-server "$@"
cp target/cli/tik target/tik
cp target/server/tik-server target/tik-server

echo "==> built:"
ls -lh target/tik.jar target/tik target/tik-server
