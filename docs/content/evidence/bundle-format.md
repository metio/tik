---
title: Bundle format
description: tik-evidence-bundle version 4 — the on-disk contract, the checks a reader runs, and the rules that govern change.
tags: [evidence, bundle, format, specification, verification]
---

`tik-evidence-bundle`, version 4. A gzipped tar holding one ticket and
everything its derivation needs.

```sh
tik bundle <id> --out evidence.tgz
```

```text
bundle.edn                          the format name and version
actors                              the signer registry: composite keys and allowed-signers lines
anchors/<instant>.edn               the migration anchor, where the store has one
anchors/<instant>.csig.<fpr>        its witness signatures
pq-signers                          the ML-DSA-65 key registry, where the store keeps one
signatures.edn                      the signature policy, where the store sets one
roles.edn                           unsigned role membership, where the store keeps that file
register/tickets/<uuid>/events/<id>.edn         the signed role register, where the store keeps one
register/tickets/<uuid>/events/<id>.csig.<fpr>  its authorities' composite signatures
register/tickets/<uuid>/events/<id>.sig.<fpr>   their security keys' touches
delegation.edn                      the store's delegation policy, where it sets one
identity/<event-id>.edn             key bindings and delegations, as signed registry events
identity/<event-id>.csig.<fpr>      their composite authorship signatures
identity/<event-id>.sig.<fpr>       their SSHSIG authorship signatures
identity/keys/<kid>.pem             the issuer keys those bindings rest on
processes/by-hash/<hash>.edn        the definition the ticket pinned
processes/by-hash/<hash>.csig.<fpr> its composite publication signatures
processes/by-hash/<hash>.sig.<fpr>  its SSHSIG publication signatures
tickets/<uuid>/events/<id>.edn      the append-only log
tickets/<uuid>/events/<id>.csig.<fpr>     composite authorship signatures
tickets/<uuid>/events/<id>.sig.<fpr>      SSHSIG authorship signatures
tickets/<uuid>/events/<id>.pqsig.<fpr>    post-quantum authorship signatures
tickets/<uuid>/events/<id>.cwitness.<fpr> composite witness marks over a head
tickets/<uuid>/events/<id>.witness.<fpr>  SSHSIG countersignatures over a head
tickets/<uuid>/events/<id>.pqwitness.<fpr>  ML-DSA-65 countersignatures sealing an ancestry
tickets/<uuid>/blobs/<hash>         attached artifacts, addressed by content
verify.sh                           a coreutils implementation of the checks
README.md                           what the recipient is holding
```

## What a reader may assume

**Every stored file's name is the SHA-256 of its bytes**, prefixed
`sha256-`. Event and definition files carry a `.edn` suffix after the
address; blobs are named by the bare address. `sha256sum` alone audits
the archive.

**Event bytes are exactly the hashed region.** An event file holds the
canonical serialization *without* its `:event/id`, because the filename
is the id. Re-emitting a parsed event reproduces the file byte for byte.

**Signatures are detached siblings.** `<id>.csig.<fingerprint>` is a
composite signature (ADR 0055): RFC 10073 `id-MLDSA87-ECDSA-P384-SHA512`
over the event's stored bytes under the context string `tik-event`, by the
composite key whose raw 2689 bytes hash (SHA-256, hex) to `<fingerprint>`.
Both halves sign the message representative
`M' = "CompositeAlgorithmSignatures2025" ‖ "COMPSIG-MLDSA87-ECDSA-P384-SHA512" ‖ len(ctx) ‖ ctx ‖ SHA-512(M)`:
ML-DSA-87 with the label `COMPSIG-MLDSA87-ECDSA-P384-SHA512` as its FIPS 204
context string, and ECDSA on P-384 with SHA-384. The signature is the
4627-byte ML-DSA-87 signature followed by the DER ECDSA signature, and it
counts only when both verify. `actors` registers a composite key as
`<actor> namespaces="<list>" mldsa87-p384 <base64> [comment]`, with every
namespace named exactly. A definition's `<hash>.csig.<fingerprint>` is
its publication: a composite signature over the definition's bytes under
`tik-process`, by a key `actors` grants `tik-process`, whose actor is the
publisher. `<id>.sig.<fingerprint>` covers the
event's stored bytes under the `tik-event` namespace; `<id>.witness.<fpr>`
covers a head under `tik-witness`; a definition's `.sig.<fpr>` uses
`tik-process`. Each verifies with `ssh-keygen -Y verify` against
`actors`. `<id>.pqsig.<fpr>` is the raw FIPS 204 ML-DSA-65 signature over
the bytes `tik-event-v1`, a NUL byte, then the event's stored bytes, by
the `pq-signers` key whose DER SubjectPublicKeyInfo hashes (SHA-256, hex)
to `<fpr>`.

**The migration anchor travels whole.** A store that moved to composite
signatures keeps one signed anchor listing the verdict each earlier
event's classical signature earned at migration time (ADR 0055 point 8).
`anchors/<instant>.edn` is the canonical EDN, on one line, of

```clojure
{:anchor/actors "<hex SHA-256 of the actors file it used>"
 :anchor/at #inst "<instant>"
 :anchor/events {"sha256-…" {:actor "seb" :key "SHA256:…" :verdict :verified}
                 "sha256-…" {:verdict :unsigned}
                 "sha256-…" {:verdict :failed}}
 :anchor/format 1}
```

named by its own `:anchor/at`. It lists the events of every ticket, so the
bundle carries it unchanged and a reader pins it by the SHA-256 of its
bytes. `anchors/<instant>.csig.<fpr>` is a composite signature over those
bytes under the context string `tik-anchor`, by a witness key: one `actors`
grants `tik-anchor` and no namespace other than `tik-anchor` and
`tik-witness`.

**Exactly one ticket directory, with exactly one root event.** Every
parent an event names is present in the same directory, so the Merkle DAG
the log commits to is complete.

**The pinned definition travels.** The create event carries
`:ticket/process-hash`, and `processes/by-hash/<that hash>.edn` holds the
definition whose content address equals it.

**`identity/` holds excerpts.** A key binding travels as the single
registry event that made it, with its own authorship signature and the
issuer's public key. Its parents live in a registry ticket that stays
behind, so its standing rests on its content address plus the issuer's
signature over the id-token it carries.

**Delegations travel with the verdicts they cover.** A verdict of
`tik review --batch` counts only through a delegation: one that names the
event by the SHA-512 of its bytes (ADR 0068), or one that names the
throwaway key that signed it (ADR 0037). The bundle carries every
delegation covering one of its events, and `delegation.edn`
(`{:require-touch true}` or `false`) when the store sets a delegation
policy. A bundle without `delegation.edn` credits delegations without a
touch requirement, as a store without a policy does.

**The signed role register travels where the store keeps one.**
`register/` holds its one ticket (ADR 0039): every event with its
signatures, so a reader folds the same membership the store does. The
first `[:register :authorities]` assertion is the genesis. It names each
authority's composite key as `:key` and, where the authority has one, the
security key whose touch its edits need as `:touch-key`, and it counts
only when every key it names signed it. The ticket's id follows from those
keys: it is the UUID of version 8 made from the SHA-256 of
`tik/role-register`, a space, and their fingerprints, sorted and joined by
commas. Every later edit counts only when an authority the register then
names signed it. The keys come from the register alone, never from
`actors`. A `register/` with no such genesis, with more than one ticket, or
beside a `roles.edn` makes the bundle unreadable.

A role that the store's definitions open to agents (`:admits :agents` or
`:anyone`) counts members the register does not declare human. Where the
pinned definition does not say so itself, the bundle carries a definition
of the store that does, beside the pinned one in `processes/by-hash/`.

**A store without a signed register sends its `roles.edn`.** It
maps each role to its members in the shape a definition declares,
`{:role {:members ["actor" …]} …}`, and replaces the definition's
members role by role. A bundle with neither `register/` nor `roles.edn`
re-derives under the definition's members, as a store without either does. A `roles.edn`
that is present and does not parse, does not have that shape, or is not
a regular file makes the bundle unreadable: a reader refuses it rather
than fall back to the definition's members, because the register is how
a member's departure is expressed. The file carries no content address
and no signature, so it states the membership the producing store held
without proving it.

**`bundle.edn` declares the packaging version and nothing else.** The
ticket, the head, the definition and the stage are derivable from the
files, so the manifest names none of them and nothing in it is trusted.
A bundle without a manifest is version 1. A reader declines a bundle
that declares a version it does not know.

## The checks

These are what the format promises. `verify.sh` implements them with
coreutils, OpenSSL 3.5 or later and — for SSHSIG signatures — `ssh-keygen`;
[`tik rederive`](/evidence/re-deriving/) implements them in process. The
script travels inside the archive it checks, so read it before you run
it, or run this list yourself.

1. **Integrity.** Every `tickets/*/events/*.edn`,
   `register/tickets/*/events/*.edn`, `identity/*.edn`,
   `processes/by-hash/*.edn` and `tickets/*/blobs/*` hashes to its own
   name.
2. **Shape.** Exactly one ticket directory.
3. **Completeness.** Every parent referenced by an event is present, and
   exactly one event has empty `:event/parents`.
4. **Composite authorship.** Every `.csig.` sidecar of a definition
   verifies under `tik-process` by a key `actors` grants it. Every
   `.csig.` sidecar of an event verifies *as the
   actor its own event names*: `actors` registers the key it names once,
   for that actor, with `tik-event`, and both halves verify. A `.csig.`
   sidecar whose key `actors` does not register still counts when a
   delegation in `identity/` covers it under the conditions of check 5
   and names that composite key; the delegation itself may then be
   trusted through a composite signature by its actor in place of an
   SSHSIG one, except where `delegation.edn` requires a touch.
   Where the host's `openssl` has no ML-DSA-87, `verify.sh` still fails
   a composite signature whose P-384 half does not verify, and leaves any
   other unchecked, which is not a pass.
5. **SSHSIG authorship.** Every `.sig.` sidecar verifies *as the actor its own
   event names* — binding `-I` to `:event/actor` rather than accepting
   whoever happened to sign, so a registered actor cannot sign another's
   authorship.
   Every `.pqsig.` sidecar likewise verifies as its event's actor through
   a `pq-signers` line that allows the `tik-event` namespace. A
   `.pqsig.` sidecar without `pq-signers` fails, and
   `verify.sh` leaves one unchecked, which is not a pass, where the host's
   `openssl` has no ML-DSA-65.
   Two kinds of `.sig.` sidecar pass without verifying through `actors`,
   each at most 4096 bytes long and named with the fingerprint of the key
   its bytes embed (`verify.sh` does not read the embedded key):
   - one whose event a covering anchor (check 10) lists `:verified` for
     its own actor, under the key the sidecar's name carries: the first 16
     hex digits of the digest in the anchor's `:key`. It is not read;
   - one by a key `actors` does not name, beside a composite signature of
     the same event that verifies (check 4).

   Where the anchor's or that composite signature is left unchecked,
   `verify.sh` notes the sidecar as depending on it.

   A `.sig.` sidecar whose key `actors` does not grant still counts when
   a delegation in `identity/` covers it:
   - the delegation is an attestation by the event's actor, verifying
     through an `actors` line no key binding earned, and touched where
     `delegation.edn` requires it;
   - its window is at most five minutes and holds the event's
     `:event/at`;
   - its scope names the event's ticket together with one of the event's
     parents;
   - its facts name the path the event asserts;
   - the sidecar verifies against the key the delegation names.

   An event no composite signature and no covering anchor covers counts
   without any sidecar when a delegation in `identity/` names it:
   - the delegation's body is exactly
     `{:claim :delegation :delegation/events #{"sha512-<128 hex>" …}}`,
     with 1 to 4096 digests and no other key;
   - the delegation is by the event's actor and trusted as check 4 and
     this one say, touched where `delegation.edn` requires it;
   - the event is a `:fact/assert`, and the SHA-512 of its stored bytes is
     among the digests.

   Where such an event is named only by delegations that are not trusted,
   the bundle fails. `verify.sh` leaves a delegation whose signature the
   host cannot check unchecked, which is not a pass.
6. **Countersignature.** Every `.cwitness.` sidecar is a witness mark
   (ADR 0055 point 9): one line of canonical EDN,
   `{:witness/at #inst "…" :witness/head "<id>" :witness/signature "<base64>" :witness/ticket #uuid "…"}`,
   naming the head and the ticket it sits beside, whose signature is a
   composite signature under `tik-witness` over the same line without
   `:witness/signature`, by a key `actors` grants `tik-witness` and
   nothing beyond `tik-witness` and `tik-anchor`. Every `.witness.`
   sidecar verifies as a registered principal under `tik-witness`, except
   one a covering anchor stands for as in check 5, which is not read and
   witnesses nobody. Every `.pqwitness.` sidecar
   is an ML-DSA-65 signature over `tik-witness-v1\0` followed by the
   event's bytes, by a `pq-signers` key allowed `tik-witness`.
7. **Signature policy.** Where `signatures.edn` travels, it reads as
   `{:require #{:ssh-ed25519 …} :from <instant>}` over the algorithms
   `:ssh-ed25519` and `:ml-dsa-65`, or the bundle fails. Every event
   carries a verifying `ssh-ed25519` signature by its actor, or a covering
   anchor lists it `:verified` for that actor; from `:from`
   on, also one for every other required algorithm; and where
   `:ml-dsa-65` is required, every event claimed before `:from` is a
   `.pqwitness.` event or one of its ancestors.
8. **Key bindings.** For each binding in `identity/`: the issuer signed
   the id-token, using the key at `identity/keys/<kid>.pem`; the token's
   `sub` and `iss` equal the binding's; the token was live at the
   binding's `:event/at`; the token names the key it binds (ADR 0035)
   with `tik-key-` followed by the hex SHA-256 of the key's type and
   base64 blob joined by one space, without the key's comment, either as
   its `nonce` or after the `#` at the end of an `aud` entry; and the key
   it binds appears in `actors`.

9. **Migration anchor.** Every `anchors/<instant>.edn` reads as the
   canonical form above, its name is its own `:anchor/at`, at least one
   witness signature travels with it, and every one that does verifies.
   A reader may pin the anchor's digest (`verify.sh --expect-anchor
   <sha256>`, `tik rederive --expect-anchor <sha256>`): the bundle then
   fails unless that anchor travels and verifies, and no other anchor
   covers an event.
10. **Coverage.** An event is covered when a composite signature by its
   own actor verifies (check 4), or a covering anchor lists it
   `:verified` for that actor. Without a pin every anchor that verifies
   covers; with one, only the pinned anchor. Both verifiers report how
   many events are covered each way, and how many are not, which ADR 0055
   credits with nothing.
11. **Role register.** Where `register/` travels, every parent its events
   name is present, its genesis is signed by every key it names, touched
   where an entry asks for it, and its ticket id is the one its roots
   give. Every other event under an authority's actor carries that
   authority's composite signature under `tik-event`, by a key an
   authorities assertion the authorities signed names, and the touch its
   entry asks for. An event by anybody else is a note and counts for
   nothing. A reader may pin the roots
   (`--expect-register-root <fpr,…>` on both verifiers): the bundle then
   fails unless its register has exactly them. Without a pin both print
   the roots, which prove nothing until somebody compares them with the
   authorities' keys. `tik rederive` also applies the threshold of an
   authority change and the revocation of removed keys, and fails an edit
   that puts an agent into a role reserved for humans. Where a definition
   in the bundle declares a role `:admits :humans` and no `register/`
   travels, both print a note: only the pin tells a store without a
   register from a bundle whose register was removed. Neither can see that
   a newer edit was left out, such as the removal of a member, because the
   register without it is complete in itself.
12. **Facts only a human may assert.** Where the definition the ticket
   pins after its last migration declares a role `:admits :humans`, a fact counts for it only when a
   composite key the register pins for its author stands behind it: the
   key that signed the event, or the key that signed a delegation covering
   it, by throwaway key or by digest. The bundle fails when the last fact
   on a path such a role must sign is an assertion by a member without
   one, and when that definition does not travel.

### The result of verify.sh

The last line and the exit status of `verify.sh` give its result:

| Exit status | Last line | Meaning |
| --- | --- | --- |
| 0 | `bundle: PASS` | every check ran and held |
| 1 | `bundle: FAIL` | at least one check failed |
| 2 | the usage, or what `--expect-anchor` or `--expect-register-root` takes | wrong arguments |
| 3 | `bundle: UNCHECKED` | nothing failed, and at least one signature could not be checked on this host |

A host without ML-DSA in its `openssl` still runs every other check, so a
file whose bytes do not match their name fails there too. A message before
the last line counts the unchecked signatures by kind and names the
`openssl` it found. Status 3 vouches for nothing the unchecked signatures
cover: check the bundle again with OpenSSL 3.5 or later.

The `openssl` of macOS is LibreSSL, which has no ML-DSA. Homebrew's
`openssl@3` is OpenSSL 3.5. It is keg-only, so it has to be put first on
`PATH`:

```sh
brew install openssl@3
PATH="$(brew --prefix openssl@3)/bin:$PATH" ./verify.sh
```

### What the checks establish

Check 8 is checkable offline because the issuer's key travels in the
archive, and it says exactly this much: *whoever built this bundle holds
a token that this key signed, for this subject and this bound key, at
that moment.*
Recognizing the key as the issuer's is the reader's job, the same way
recognizing an `actors` line is — a subject like
`repo:metio/tik:ref:refs/heads/main` is worth what the reader knows about
that repository and that IdP.

An uncovered event is a note rather than a failure, and a
binding whose issuer key is absent grants nothing and is reported as
such. Everything else in the list is a failure.

Deriving the ticket's stages needs the definition as well, which is where
`tik rederive` goes on and `verify.sh` stops.

## Compatibility

Version 4 is the layout above. It adds the signed role register to version
3, whose reader would pass over `register/` and derive under the
definition's own members. Version 3 added delegations that name events by
digest to version 2, whose reader would credit nothing to those events.
Version 2 added composite signatures, composite keys in `actors` and the
migration anchor to version 1, which a version-1 reader would pass over.
The rules below are what
a reader written against a version may rely on.

**A reader ignores what it does not recognize.** Unknown files,
directories and manifest keys are passed over. That is what makes the
additions in the next paragraph safe.

**These may appear without a version bump:**

- new top-level files and directories;
- new files inside existing directories, including new sidecar kinds
  (`<id>.<kind>.<fingerprint>`);
- new keys in `bundle.edn`;
- new event types, fact paths, guard operators and process keys inside
  the files, which are versioned by the kernel's own vocabularies rather
  than by this format;
- any change to `verify.sh` and `README.md`, which carry no contract of
  their own.

**These force a version bump:**

- moving, renaming or removing anything the layout names;
- changing what a name means — a different hash function, a different
  suffix convention, a signature namespace;
- changing the canonical serialization, which changes every event id and
  is versioned separately by `tik.canonical/format-version`;
- carrying more than one ticket;
- anything else that makes a conforming reader of the previous version
  compute a different answer or fail.

A reader holding a bundle whose major version it does not know declines
it and says so.

## Reading a bundle yourself

The archive unpacks to plain files, so an implementation in any language
is a hash, a signature check and an EDN reader.

```sh
mkdir bundle && tar xzf evidence.tgz -C bundle && cd bundle

# 1. integrity, without any tool of ours
sha256sum tickets/*/events/*.edn | while read sum f; do
  [ "sha256-$sum" = "$(basename "$f" .edn)" ] || echo "MISMATCH $f"
done

# 2. SSHSIG authorship, as the actor each event names
for sig in tickets/*/events/*.sig.*; do
  ev="${sig%%.sig.*}.edn"
  actor=$(sed -n 's/^{:event\/actor "\([^"]*\)".*/\1/p' "$ev")
  ssh-keygen -Y verify -f actors -I "$actor" -n tik-event -s "$sig" < "$ev"
done
```

A composite signature takes a few more steps, all with OpenSSL 3.5 or
later; `composite_verify` in `verify.sh` is one implementation. Decode the
key from its `actors` line, split it after 2592 bytes and the signature
after 4627, build `M'` with `openssl dgst -sha512 -binary`, then verify the
ML-DSA-87 half with `openssl pkeyutl -verify -rawin -pkeyopt
hexcontext-string:<hex of the label>` and the P-384 half with `openssl dgst
-sha384 -verify`, each against its half of the key wrapped in a
SubjectPublicKeyInfo.

Canonical bytes sort map keys, so `:event/actor` always leads an event
file — which is why one `sed` finds it.

## Relationship to in-toto

[in-toto](https://in-toto.io/) attestations describe a build: this
subject, this predicate, signed by this functionary. A bundle carries a
different kind of thing — the facts, the rules that judge them, and the
means to recompute the verdict offline. in-toto's nearest analogue is the
layout, and a tik process definition already is one.

The two compose. `tik bridge intoto` reads a SLSA provenance, an SPDX or
CycloneDX SBOM, or a vulnerability report into an attestation event, so
an `:attested-within` guard is satisfied by the format your pipeline
already emits, and the result travels in a bundle.
