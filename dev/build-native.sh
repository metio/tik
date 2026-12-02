#!/bin/sh
# SPDX-FileCopyrightText: The tik Authors
# SPDX-License-Identifier: 0BSD
#
# Build the single-binary tik: uberjar, then GraalVM native-image.
# Run with the toolchain .breto.edn names: breto run sh dev/build-native.sh
#
# The result links only glibc dynamically, so it runs on any glibc distro
# with no JVM and no babashka. The build needs a static zlib (libz.a, in
# zlib1g-dev on Debian and Ubuntu), which GraalVM does not ship. Alpine
# users run the uberjar with babashka instead.
#
# TIK_MAIN names another entry point (default tik.main) and TIK_TARGET
# another output directory (default target); TIK_LINK=dynamic links zlib
# dynamically for a host without libz.a. Further arguments go to
# native-image. dev/measure-split.sh builds its three images this way.
set -eu
cd "$(dirname "$0")/.."

main=${TIK_MAIN:-tik.main}
target=${TIK_TARGET:-target}
link="--static-nolibc"
if [ "${TIK_LINK:-static}" = dynamic ]; then link=""; fi

echo "==> uberjar (tools.build) for $main"
clojure -T:build uber :main "$main" :target "\"$target\""

echo "==> native-image"
# shellcheck disable=SC2086 # $link is one flag or none
native-image \
  -jar "$target/tik.jar" \
  -o "$target/tik" \
  $link \
  --no-fallback \
  --install-exit-handlers \
  --enable-http --enable-https \
  --enable-native-access=ALL-UNNAMED \
  -march=compatibility \
  --features=clj_easy.graal_build_time.InitClojureClasses \
  --initialize-at-build-time=com.fasterxml.jackson \
  -J-Xmx6g \
  "$@"

echo "==> built:"
ls -lh "$target/tik"
