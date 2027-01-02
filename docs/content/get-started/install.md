---
title: Install
description: Run the native binary or the uberjar, run from source with babashka, or work inside the breto environment.
tags: [install, binary, babashka, breto]
---

Each release publishes two native binaries per platform, `tik` and
`tik-server`, an uberjar, a `SHA256SUMS` file covering all of them, and a
cosign keyless signature over those checksums.

## Download a release

From the [releases page](https://github.com/metio/tik/releases):

- **`tik-linux-amd64-glibc`** — the native binary for linux/amd64 against
  glibc, no runtime needed.
- **`tik-linux-aarch64-glibc`** — the native binary for linux/arm64 against
  glibc, no runtime needed.
- **`tik-darwin-aarch64`** — the native binary for macOS on Apple silicon,
  no runtime needed. It carries an ad-hoc code signature and is not
  notarised.
- **`tik-server-linux-amd64-glibc`**, **`tik-server-linux-aarch64-glibc`**
  and **`tik-server-darwin-aarch64`** — `tik-server` for the same
  platforms: the board, MCP, the backend, the notifier and the webhook.
  Only a host that serves needs it. Install it beside the `tik` of the
  same release, as `tik-server`, since it starts that `tik` for every
  write and refuses one of another build.
- **`tik.jar`** — the uberjar, for Windows and Intel Macs. Runs every
  verb of both binaries on any JDK 21: `java -jar tik.jar --help`. The
  container image is the universal deployment path.
  Its TLS connections offer the groups of the JDK that runs it. On JDK
  25.0.5 or later, this option makes them offer what the native binaries
  do, ML-KEM-1024 first:
  `-Djdk.tls.namedGroups=SecP384r1MLKEM1024,X25519MLKEM768,x25519,secp384r1,secp256r1,secp521r1`,
  before `-jar`.

```sh
chmod +x tik-linux-amd64-glibc
./tik-linux-amd64-glibc --help
```

A browser marks what it downloads on macOS as quarantined, and Gatekeeper
refuses to start a quarantined binary that is not notarised. Remove the
mark after checking the download; `curl` and breto set none:

```sh
xattr -d com.apple.quarantine tik-darwin-aarch64
chmod +x tik-darwin-aarch64
./tik-darwin-aarch64 --help
```

Verify before trusting. The checksums cover the downloads, and the cosign
bundle covers the checksums:

```sh
sha256sum --check --ignore-missing SHA256SUMS
grep " tik-darwin-aarch64$" SHA256SUMS | shasum -a 256 --check   # macOS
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

Commands find a store the way git does: `TIK_ROOT` wins, then the store
`tik --store <name>` or `TIK_STORE` names in the host's store registry,
otherwise the nearest ancestor directory holding `tickets/`, `tik.db`, or
`.tik/`, otherwise the current directory. `tik init` marks one explicitly —
`--sqlite` for the single-file backend, `--hidden` to keep everything
inside `.tik/` when the store sits above several repositories.

### Naming stores on one host

`~/.config/tik/stores.edn` (below `$XDG_CONFIG_HOME` when it is set) names
every store of the host, with its root, the organisation it belongs to
and the actor you act as in it:

```clojure
{:stores {:work {:root "~/work/.tik" :org "work" :actor "alice"}
          :home {:root "~/home/.tik" :org "home" :actor "alice"}}}
```

`tik --store work ls` and `TIK_STORE=work tik ls` then work from any
directory, and sign as the entry's actor unless `--actor` or `TIK_ACTOR`
names another. The flag goes before the command and beats `TIK_STORE`;
`TIK_ROOT` beats both. `:root` names the store root itself, the `.tik`
directory of a hidden store. A name the registry does not hold, or a
malformed registry, is refused rather than falling back to the directory
walk.

`tik store ls` lists the registry and marks the store a command here acts
on, and `tik store which` prints that store's name, or `--edn` its
entry, and exits 1 when the registry does not name it. A wrapper that
must sign only in a registered store runs it first.

An entry may name a store on a tik server with `:url` (https, or http to
a loopback address) instead of `:root`:

```clojure
{:stores {:hosted {:url "https://tik.example.org/s/work" :org "work" :actor "alice"
                   :key "~/.ssh/tik_ed25519"}}}
```

`tik --store hosted ls` then works from the replica the URL stands for,
the same directory a URL in `TIK_ROOT` names, and clones it on first use,
pinning the trust inputs the server serves at that moment. The entry's
`:actor` and `:key` sign the requests to the server and the events the
replica writes, unless `--actor`, `TIK_ACTOR`, `--key` or `TIK_KEY` name
others. `:key` is a file path, `{:file …}`, `{:credential …}` or
`{:command [...]}`, whose output is kept in a directory only you can
enter until the command ends.
