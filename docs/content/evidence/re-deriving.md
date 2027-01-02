---
title: Re-deriving a bundle
description: tik rederive checks a bundle and recomputes what its facts imply — at a terminal, or over HTTP with a badge that names the derivation.
tags: [evidence, bundle, badge, verification, cli]
---

`verify.sh` answers one question: are these bytes what they claim to be?
`tik rederive` answers the other one: what do they add up to?

```sh
tik rederive evidence.tgz
```

```text
bundle sha256-04a0bf413895fefb1c20e9231632fbc0d0a0d768275b42c097581ed19365973a
  format    tik-evidence-bundle version 1
  ticket    e26a1d57-6643-4564-99fa-8968ced7afa5  "2026.8.6132954"
  events    10
  judged by release sha256-3c577f361a46ec2166b7f4d6fb875d2de4e317f478d425eb4ae39f77fdcb9aca

verification
  ok   … hashes to its name and is schema-valid
  ok   every referenced parent is present
  ok   exactly one root event
  ok   … verifies as ci
  ok   ci is bound to its key by repo:metio/tik:ref:refs/heads/main, per …
  => the bytes are what they claim to be

derivation at 2026-08-06T20:29:26.198Z
  reached   :attested, :built, :scanned
  current   :attested, :scanned
  :built
      ✓ [:fact [:version]]
      ✓ [:signed-by :ci [:commit]]
      ✓ [:artifact "checksums/"]
  :scanned
      ✓ [:attested-within :vulnerability-scan "P1D"]
```

It takes a `.tgz`, an unpacked directory, or an `https` URL, and exits 1
when the bundle fails to verify — a derivation over bytes that are not
what they claim to be is worth nothing. `--edn` prints the same result as
data.

A bundle whose `roles.edn` is present but does not read as a role
register is refused with exit 1 and nothing derived from it; the service
answers such a bundle with status 400. The same goes for a signed role
register in `register/` whose genesis not every root it names signed.
Without either, the definition's members stand (see [Bundle format](/evidence/bundle-format/)).

## Derivation names its instant

`reached` above is what the pinned rules grant **at the instant printed
under it**. The release process demands a vulnerability scan attested
within a day; a month from now the same archive, byte for byte, derives
`:built` alone — the scan it carries is real, signed, and too old for the
rule that reads it.

That is the reason to re-derive rather than record. A stored "passed"
survives its own evidence; a derivation ages with it.

## Gating on a bundle

Four flags turn re-derivation into a check a consumer's own CI can stand on:

```sh
tik rederive https://example.com/evidence.tgz \
  --expect-stage :published \
  --expect-definition sha256-3c577f361a46ec2166b7f4d6fb875d2de4e317f478d425eb4ae39f77fdcb9aca
```

Exit 0 when every named stage is reached under that exact definition, 1
otherwise, with a line saying which expectation failed and what was
derived instead.

**Pin the definition.** A bundle carries the rules that judged it, so a
supplier who writes those rules can reach any stage they choose —
`:published` becomes a claim about a process only once the reader names
*which* process. That is why `--expect-definition` takes the full hash
and refuses an abbreviation: eight hex characters is thirty-two bits for
somebody to collide with deliberately, and the value is pasted into a
workflow file once.

**Name who may bind a key.** A key the bundle earned through an identity
binding was accepted under the supplier's binding policy and checked
against issuer keys the supplier shipped, and the supplier chose both. A
token signed by a key the supplier made up can name any issuer and
subject. `--expect-bindings` applies your policy and your keys instead.
The policy has the shape `oidc.edn` uses:

```clojure
{:bindings {"ci" [{:issuer "https://token.actions.githubusercontent.com"
                   :subject "repo:supplier/proj:ref:refs/heads/main"}]}}
```

```sh
tik rederive evidence.tgz --expect-bindings reader-oidc.edn
```

The issuer keys are read from `jwks/` beside that file, the layout a tik
store root already has, so a reader who runs tik points at their own
`oidc.edn` and pins issuers with `tik bridge jwks`. Every bound key must
then come from an issuer and subject your file permits for that actor,
with a token a key you pinned for that issuer signed. A subject ending in
`*` admits every subject that starts with what precedes it. A bundle whose signers are all listed in
its `actors` file passes and says that no signer rests on a binding. A
file without `:bindings`, or one that does not parse, is refused: a
policy that says nothing would pass every bundle.

**Pin the migration anchor.** A store that moved to composite signatures
covers its earlier events through one anchor signed by a witness key
(ADR 0055), and the witness key is one the bundle's own `actors` names.
`--expect-anchor` takes the SHA-256 of the anchor file you trust,
published outside the store:

```sh
tik rederive evidence.tgz --expect-anchor sha256-<64 hex>
./verify.sh --expect-anchor sha256-<64 hex>
```

The bundle then fails unless that anchor travels and verifies, and no
other anchor covers an event. An SSHSIG signature of an event the anchor
lists as verified is not read, so a bundle passes although its `actors`
no longer names the key that made it.

**Pin the role register.** A store with a signed role register (ADR 0039)
sends it along, and the register names its own authorities, so a supplier
can root one in keys of their own. `--expect-register-root` takes the
fingerprints of the root keys you trust, separated by commas:

```sh
tik rederive evidence.tgz --expect-register-root <64 hex>,<64 hex>
./verify.sh --expect-register-root <64 hex>,<64 hex>
```

The bundle then fails unless its register has exactly those roots. Without
the pin, a bundle whose `register/` was removed still passes: both verifiers
print a note when a definition in it reserves a role for humans. An edit
left out of the register, such as the removal of a member, shows in neither,
so ask the store itself who is a member today. The
fingerprint of a composite key is the SHA-256 of its raw bytes, which
`base64 -d | sha256sum` prints for the base64 in its `actors` line.

## In GitHub Actions

```yaml
permissions:
  contents: read
steps:
  - uses: metio/tik/.github/actions/install@2026.8.7062815
  - uses: metio/tik/.github/actions/verify@2026.8.7062815
    with:
      bundle: https://github.com/you/proj/releases/download/v1/evidence.tgz
      expect-stage: ":published"
      expect-definition: "sha256-3c577f36…"
```

The ref you pin *is* the tik you get: with no `version` input, the
installer resolves the release matching its own ref, so a pinned action
and a pinned tool are one decision rather than two.

The installer verifies before it trusts. It fetches the release's
`SHA256SUMS`, checks the cosign keyless signature naming the release
workflow that produced it, and only then checks the binary against those
checksums — an installer for a verification tool has no business asking
you to trust an unverified download. Linux/amd64 gets the native binary;
other platforms get the portable jar and need a JDK already on PATH.

`verify` needs `tik` on PATH and does one thing with it, so bring your
own build if you have one.

## The service

```sh
tik-server rederive --port 7788
```

The service binds 127.0.0.1 unless `--host` names another address; a
service meant for other machines, or one in a container, passes
`--host 0.0.0.0`.

```text
POST /rederive                     the bundle as the request body -> EDN
GET  /derivation?bundle=<url>      fetch it, re-derive, render the page
GET  /badge.svg?bundle=<url>       the same, as a badge
```

Every request re-derives. The one thing held between requests is a cache
keyed by the bundle's content address *and* the minute the answer was
computed for — both inputs to the derivation, both immutable, so an entry
is either exactly right or absent and the whole cache is disposable.

The service fetches `https` URLs whose every resolved address is public,
follows at most four redirects, checking each hop, and caps what it will
download. Each host is resolved once and the connection goes to the
address that was checked, so a name that answers with a private address
a moment later cannot redirect the fetch into the network the service
runs in. Every answer carries `X-Content-Type-Options: nosniff`,
`Referrer-Policy: no-referrer` and a `Content-Security-Policy` that loads
nothing and lets no page frame it. It runs nothing from inside a bundle: the `verify.sh` that
travels in an archive is a convenience for whoever chooses to run it, and
the service implements the checks itself.

Point a README badge at a release artifact:

```markdown
[![evidence](https://your-host/badge.svg?bundle=https://github.com/you/proj/releases/download/v1/evidence.tgz)](https://your-host/derivation?bundle=https://github.com/you/proj/releases/download/v1/evidence.tgz)
```

## What a badge says

The stages the pinned definition grants, and which definition granted
them: `release@3c577f36 · :attested · :scanned`. The badge links to a
page carrying the guards that held, the ones that did not, who may sign
in this bundle and on whose say-so, and the two commands that reach the
same answer with the service switched off.

A badge is a derived conclusion displayed as though it were a fact, which
is the one thing [derived beats
declared](/concepts/derived-beats-declared/) forbids storing. Three
properties keep it honest:

- **it is derived per request**, so it is a lens rather than a status;
- **it names the derivation** — stages, definition hash, instant — where
  a word like *compliant* would name a policy it cannot see;
- **the service is disposable.** Delete it and the bundle still checks
  out with coreutils. A verification service that becomes the authority
  has re-introduced exactly the trust the bundle removes.

The colour follows the same rule: one shade for a bundle that verifies,
red for one that does not. Green would read as approval, and the badge
reports a derivation, which is a different kind of claim.

## Publishing bundles from CI

The wedge is one line over evidence a pipeline already produces. tik's own
release workflow records the version, the commit, the image digest and
the checksums file as signed facts, imports the SBOM, provenance and scan
as attestations through `tik bridge intoto`, and ships the result:

```sh
tik bundle "$TICKET" --out "evidence-$VERSION.tgz"
```

CI signs with an ephemeral key bound to its workload identity ([ADR
0023](/decisions/0023-key-bindings-are-evidence/)), so the bundle carries
the binding and its issuer's key, and a recipient re-earns that trust from
the issuer's own signature.
