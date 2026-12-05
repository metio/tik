---
title: Install
description: Run the native binary or the uberjar, run from source with babashka, or work inside the breto environment.
tags: [install, binary, babashka, breto]
---

Each release publishes two downloads, a `SHA256SUMS` file covering both,
and a cosign keyless signature over those checksums.

## Download a release

From the [releases page](https://github.com/metio/tik/releases):

- **`tik-linux-amd64-glibc`** — the native binary, no runtime needed. It is
  labelled for exactly what it is: linux/amd64 against glibc.
- **`tik.jar`** — the uberjar, for macOS, Windows, and arm. Runs on any
  JDK 21: `java -jar tik.jar --help`. The container image is the universal
  deployment path.

```sh
chmod +x tik-linux-amd64-glibc
./tik-linux-amd64-glibc --help
```

Verify before trusting. The checksums cover the downloads, and the cosign
bundle covers the checksums:

```sh
sha256sum --check SHA256SUMS
cosign verify-blob SHA256SUMS \
  --bundle SHA256SUMS.bundle \
  --certificate-identity-regexp '^https://github.com/metio/tik/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## From source with babashka

The CLI runs on [babashka](https://babashka.org/), so a checkout is enough:

```sh
git clone https://github.com/metio/tik.git
cd tik
bb tik --help
```

Every command in this documentation is written as `tik`; substitute
`bb tik` when running this way.

## The breto environment

Contributors get the whole toolchain — GraalVM, Clojure, babashka,
clj-kondo, TLC — from [breto](https://github.com/metio/breto), which installs
what `.breto.edn` names:

```sh
breto run bb test
```

[Contributing](/contributing/) describes the gate a change is expected to
pass.

## Signing your writes

Every write is signed, which turns authorship into evidence anyone can
check offline. Make a composite key, register yourself as an actor and
point `TIK_KEY` at the key:

```sh
tik key generate ~/.config/tik/key > key.pub
tik actor add alice key.pub --namespaces tik-event
export TIK_KEY=~/.config/tik/key
export TIK_ACTOR=alice
```

A write without a key is refused before anything is stored. The key is
an RFC 10073 composite of ML-DSA-87 and ECDSA P-384, and each signature is
a detached sidecar beside its event that `tik verify` checks against
`actors`. The public registry (`actors`) belongs in version control; the
private key stays outside the store, readable by you alone.

## Where a store lives

Commands find a store the way git does: `TIK_ROOT` wins, otherwise the
nearest ancestor directory holding `tickets/`, `tik.db`, or `.tik/`,
otherwise the current directory. `tik init` marks one explicitly —
`--sqlite` for the single-file backend, `--hidden` to keep everything
inside `.tik/` when the store sits above several repositories.
