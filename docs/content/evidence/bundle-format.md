---
title: Bundle format
description: tik-evidence-bundle version 1 — the on-disk contract, the checks a reader runs, and the rules that govern change.
tags: [evidence, bundle, format, specification, verification]
---

`tik-evidence-bundle`, version 1. A gzipped tar holding one ticket and
everything its derivation needs.

```sh
tik bundle <id> --out evidence.tgz
```

```text
bundle.edn                          the format name and version
actors                              the allowed-signers registry
pq-signers                          the ML-DSA-65 key registry, where the store keeps one
signatures.edn                      the signature policy, where the store sets one
roles.edn                           unsigned role membership, where the store keeps that file
register/tickets/<uuid>/events/…    the signed role register, where the store keeps one
delegation.edn                      the store's delegation policy, where it sets one
identity/<event-id>.edn             key bindings and delegations, as signed registry events
identity/<event-id>.sig.<fpr>       their authorship signatures
identity/keys/<kid>.pem             the issuer keys those bindings rest on
processes/by-hash/<hash>.edn        the definition the ticket pinned
processes/by-hash/<hash>.sig.<fpr>  its publication signatures
tickets/<uuid>/events/<id>.edn      the append-only log
tickets/<uuid>/events/<id>.sig.<fpr>      authorship signatures
tickets/<uuid>/events/<id>.pqsig.<fpr>    post-quantum authorship signatures
tickets/<uuid>/events/<id>.witness.<fpr>  countersignatures over a head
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

**Signatures are detached siblings.** `<id>.sig.<fingerprint>` covers the
event's stored bytes under the `tik-event` namespace; `<id>.witness.<fpr>`
covers a head under `tik-witness`; a definition's `.sig.<fpr>` uses
`tik-process`. Each verifies with `ssh-keygen -Y verify` against
`actors`. `<id>.pqsig.<fpr>` is the raw FIPS 204 ML-DSA-65 signature over
the bytes `tik-event-v1`, a NUL byte, then the event's stored bytes, by
the `pq-signers` key whose DER SubjectPublicKeyInfo hashes (SHA-256, hex)
to `<fpr>`.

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

**Delegations travel with the verdicts they cover.** A verdict signed by
the throwaway key of a `tik review --batch` (ADR 0037) counts only
through the delegation that names the key, so the bundle carries every
delegation covering one of its events, and `delegation.edn`
(`{:require-touch true}` or `false`) when the store sets a delegation
policy. A bundle without `delegation.edn` credits delegations without a
touch requirement, as a store without a policy does.

**The signed role register travels where the store keeps one.** Its
ticket's events and signatures sit under `register/tickets/<uuid>/events/`
in place of `roles.edn`, and a reader re-derives membership from them as
the store does: the genesis names the authorities and is signed by every
key it names, the ticket's id is the name UUID of their fingerprints, and
an edit counts only when an authority in force among its ancestors signed
it. A `register/` that holds more than one register ticket, or whose
genesis is not signed by every root, makes the bundle unreadable.

**`roles.edn` travels where a store keeps the unsigned file instead.** It
maps each role to its members in the shape a definition declares,
`{:role {:members ["actor" …]} …}`, and replaces the definition's
members role by role. A bundle without `roles.edn` re-derives under the
definition's members, as a store without a register does. A `roles.edn`
that is present and does not parse, does not have that shape, or is not
a regular file makes the bundle unreadable: a reader refuses it rather
than fall back to the definition's members, because the register is how
a member's departure is expressed. The file carries no content address
and no signature, so it states the membership the producing store held
without proving it.

**`bundle.edn` declares the packaging version and nothing else.** The
ticket, the head, the definition and the stage are derivable from the
files, so the manifest names none of them and nothing in it is trusted.
A bundle without a manifest is version 1.

## The checks

These are what the format promises. `verify.sh` implements them with
coreutils, `ssh-keygen` and — for key bindings — `openssl`;
[`tik rederive`](/evidence/re-deriving/) implements them in process. The
script travels inside the archive it checks, so read it before you run
it, or run this list yourself.

1. **Integrity.** Every `tickets/*/events/*.edn`, `identity/*.edn`,
   `processes/by-hash/*.edn` and `tickets/*/blobs/*` hashes to its own
   name.
2. **Shape.** Exactly one ticket directory.
3. **Completeness.** Every parent referenced by an event is present, and
   exactly one event has empty `:event/parents`.
4. **Authorship.** Every `.sig.` sidecar verifies *as the actor its own
   event names* — binding `-I` to `:event/actor` rather than accepting
   whoever happened to sign, so a registered actor cannot sign another's
   authorship.
   Every `.pqsig.` sidecar likewise verifies as its event's actor through
   a `pq-signers` line that allows the `tik-event` namespace. A
   `.pqsig.` sidecar without `pq-signers` fails, and `verify.sh` fails
   one it cannot check because the host's OpenSSL is older than 3.5.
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
5. **Countersignature.** Every `.witness.` sidecar verifies as a
   registered principal under `tik-witness`. Every `.pqwitness.` sidecar
   is an ML-DSA-65 signature over `tik-witness-v1\0` followed by the
   event's bytes, by a `pq-signers` key allowed `tik-witness`.
6. **Signature policy.** Where `signatures.edn` travels, it reads as
   `{:require #{:ssh-ed25519 …} :from <instant>}` over the algorithms
   `:ssh-ed25519` and `:ml-dsa-65`, or the bundle fails. Every event
   carries a verifying `ssh-ed25519` signature by its actor; from `:from`
   on, also one for every other required algorithm; and where
   `:ml-dsa-65` is required, every event claimed before `:from` is a
   `.pqwitness.` event or one of its ancestors.
7. **Role register.** Where `register/` travels, it holds one ticket.
   Its genesis, the `[:register :authorities]` assertion with no such
   assertion among its ancestors, carries a touched signature by every
   key it names, as the actor named beside that key; the ticket's id is
   the UUIDv8 of the SHA-256 of `tik/role-register`, a space and the
   comma-joined, sorted `SHA256:` fingerprints of those keys
   (`ssh-keygen -lf`). Every other register event whose actor is named by
   an authorities assertion carries a touched signature by a key such an
   assertion names for that actor; an event by anybody else counts for
   nothing and is a note. With `--expect-register-root`, the roots equal
   the ones given. Causal revocation, which takes an edit away from a key
   removed in a branch it did not see, is re-derived by `tik rederive`.
8. **Key bindings.** For each binding in `identity/`: the issuer signed
   the id-token, using the key at `identity/keys/<kid>.pem`; the token's
   `sub` and `iss` equal the binding's; the token was live at the
   binding's `:event/at`; the token names the key it binds, as a `nonce`
   or an `aud` suffix equal to `tik-key-<sha256 of the key>` (ADR 0035);
   and the key it binds appears in `actors`.

Check 8 is checkable offline because the issuer's key travels in the
archive, and it says exactly this much: *whoever built this bundle holds
a token that this key signed, for this subject and this bound key, at
that moment.*
Recognizing the key as the issuer's is the reader's job, the same way
recognizing an `actors` line is — a subject like
`repo:metio/tik:ref:refs/heads/main` is worth what the reader knows about
that repository and that IdP.

An unsigned event is authenticity unclaimed rather than a failure, and a
binding whose issuer key is absent grants nothing and is reported as
such. Everything else in the list is a failure.

Deriving the ticket's stages needs the definition as well, which is where
`tik rederive` goes on and `verify.sh` stops.

## Compatibility

Version 1 is the layout above. The rules below are what a reader written
against it may rely on.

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
- anything else that makes a conforming version-1 reader compute a
  different answer or fail.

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

# 2. authorship, as the actor each event names
for sig in tickets/*/events/*.sig.*; do
  ev="${sig%%.sig.*}.edn"
  actor=$(sed -n 's/^{:event\/actor "\([^"]*\)".*/\1/p' "$ev")
  ssh-keygen -Y verify -f actors -I "$actor" -n tik-event -s "$sig" < "$ev"
done
```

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
