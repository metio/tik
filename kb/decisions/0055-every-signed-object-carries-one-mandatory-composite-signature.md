---
type: decision
status: accepted
date: 2026-12-05
title: Every signed object carries one mandatory RFC 10073 composite ML-DSA-87 signature, with no toggle and no classical-only path
supersedes: 0036-post-quantum-signatures-are-hybrid
---

# ADR 0055: Every signed object carries one mandatory composite signature

## Decision

Proposed on 2026-12-05 under ticket 35706bfc of the metio store and
accepted by the maintainer on 2026-12-05 after reviewing that ticket,
and amended the same day under ticket 132e94c6 to the scheme point 1
now names. Apart from the prototype of ticket 1, nothing is implemented
yet; the order in which it lands is under "Implementation tickets". It
writes down the maintainer's decision of 2026-12-05 and settles the points
that decision left open. Where two designs compete, the choice
ranks them most secure first, then most extensible and re-usable, then
simplest, and names the rejected ones.

**Every object tik signs carries exactly one signature: an RFC 10073
composite of ML-DSA-87 and a classical ECDSA P-384 signature, which
counts only when both halves verify. There is no switch that turns it
off, no environment variable that falls back to a classical signature,
and no store file whose absence means "classical". Derivation credits
an event only when a composite signature by its actor verifies, or when
the store's signed migration anchor lists the event as verified.**

The maintainer decided ML-DSA-87 (CNSA 2.0), a composite in the RFC
10073 format pasejo uses, and Ed25519 as its classical half. RFC 10073
defines no ML-DSA-87 + Ed25519 composite (see Context), so this record
was accepted with the composite the RFC defines for ML-DSA-87 with an
Edwards curve, `id-MLDSA87-Ed448-SHAKE256`. Later on 2026-12-05 pasejo
chose `id-MLDSA87-ECDSA-P384-SHA512` after its research found Ed448 in
hardware on no platform it checked, and the maintainer amended this
record to the same composite, so tik and pasejo share one RFC 10073 row
and one set of test vectors (kajero b914d579 and f1c852d2). Point 1
keeps Ed448 among the rejected alternatives with its reasons.

1. **The scheme is `id-MLDSA87-ECDSA-P384-SHA512` (RFC 10073, OID
   1.3.6.1.5.5.7.6.49).** Both halves sign the RFC's message
   representative `M' = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ PH(M)`, with
   PH = SHA-512. ML-DSA-87 signs `M'` with the label as its FIPS 204
   context string, and ECDSA on P-384 signs `M'` with SHA-384. The
   composite public key is 2689 bytes (ML-DSA-87 2592 ‖ the uncompressed
   P-384 point 97) and the private key 96 bytes (ML-DSA seed 32 ‖ the
   RFC 5915 `ECPrivateKey` 64, DER with the curve and without the public
   key), as RFC 10073 Table 6 states. The ECDSA half is the DER
   `Ecdsa-Sig-Value` of 8 to 104 bytes, so the signature is 4635 to 4731
   bytes (ML-DSA-87 4627 ‖ DER ECDSA) and varies in length. ML-DSA signs
   in the hedged variant, the FIPS 204 default and what pasejo uses.

   The ECDSA nonce is drawn at random. The P-384 half runs on the JDK's
   ECDSA with a `SecureRandom`, which keeps it on a different
   implementation from the ML-DSA-87 half (BouncyCastle on the JVM and in
   the native image, OpenSSL under babashka), so one library's defect
   cannot forge both. Deterministic nonces after RFC 6979 were declined:
   the JDK has no RFC 6979 mode, so they would need BouncyCastle for both
   halves, and babashka would still sign with the JDK's random nonce. The
   price is a dependency on the random source: one that repeats or
   biases nonces can leak the P-384 private key and break the classical
   half. The ML-DSA-87 half signs hedged and stays secure with a failed
   random source, so the composite still holds as long as ML-DSA-87
   does; a key that signed under a suspect source is rotated all the
   same. The prototype's checks are under "Implementation notes".

   The alternatives, ranked:
   - `id-MLDSA87-ECDSA-P384-SHA512`, chosen by the maintainer on
     2026-12-05: it keeps the decided ML-DSA-87 and the RFC 10073 format
     with a registered OID, a label and test vectors any other RFC 10073
     implementation agrees on. It is the pairing pasejo uses, so metio
     signs with one row and tests against one set of vectors. RFC 10073
     §10.4 recommends it for applications that need Level 5 throughout,
     and P-384 is the CNSA classical curve, with about 192 bits of
     classical security. P-384 keys can live in hardware (YubiKeys, the
     Android TEE) and stay non-extractable in browsers (kajero
     f1c852d2), which a later maintainer or witness key can use. The
     JDK carries ECDSA P-384 in every runtime tik has, babashka
     included.
   - `id-MLDSA87-Ed448-SHAKE256` (OID 1.3.6.1.5.5.7.6.51), with which
     this record was first accepted, rejected on the same day: about 224
     bits of classical security, no per-signature nonce to get wrong,
     and no OpenSSH key type that a reused key could come from. But
     pasejo's research found Ed448 in hardware or non-extractable
     storage on no platform it checked (Android KeyMint and StrongBox,
     the Apple Secure Enclave, YubiKey PIV and OpenPGP, WebCrypto in
     three browsers, Windows CNG, Linux) and only a pre-release, unaudited
     Rust implementation, so pasejo chose P-384, and a second pairing in
     tik would split metio's signatures across two rows, two sets of
     vectors and two verifiers.
   - A private ML-DSA-87 + Ed25519 composite built with the RFC 10073
     construction under a label of our own, rejected: it has no OID, no
     external vectors and no second implementation to test against, so
     tik would be the only verifier of its own format.
   - `id-MLDSA65-Ed25519-SHA512`, pasejo's composite before 2026-12-05:
     standard, but drops the decided ML-DSA-87.

2. **Every signed object, one scheme.** The composite signs, each under
   its own context string `ctx`, which takes over the domain separation
   SSHSIG namespaces give today:

   | Object | `ctx` | Message `M` |
   | --- | --- | --- |
   | event (including identity bindings, delegations and every other attestation, which are events) | `tik-event` | the event's stored bytes (ADR 0007) |
   | process definition publication (ADR 0015, ADR 0054) | `tik-process` | the `processes/by-hash/` file |
   | witness mark over ticket heads | `tik-witness` | the canonical witness body of point 9 |
   | migration anchor | `tik-anchor` | the canonical anchor body of point 8 |
   | role register edit (ADR 0039, proposed) | `tik-event` | the edit event's stored bytes |
   | skill manifest | `tik-skill-manifest` | the manifest bytes |
   | evidence bundle | `tik-evidence-bundle` | the bundle's signed region (ADR 0025) |
   | actor proof (backend key probe, ADR 0038 and 0050 connection proofs) | `tik-actor-proof` | the challenge |

   Event and definition signatures are detached sidecars
   `<id>.csig.<fpr>`, where `<fpr>` is the hex SHA-256 of the raw
   composite public key; witness marks are `<head>.cwitness.<fpr>`. The
   new names keep a composite sidecar from ever being parsed as an
   SSHSIG `.sig.` file. The delegated key of ADR 0037 and the key an
   identity binding binds (ADR 0023, 0026, 0035) are composite public
   keys. A binding token commits to the key it binds as ADR 0035 says,
   with `tik-key-` followed by the hex SHA-256 of the key's type and
   base64 blob joined by one space, for a composite key and for an
   OpenSSH key alike. The token carries that commitment as its `nonce` or
   as an `aud` entry ending in `#<commitment>`. An id-token itself stays
   signed by its issuer with a classical algorithm, which tik cannot
   change; the binding records that such a token was presented, and the
   composite signature of the binding event is what a later reader
   trusts.

   Amended on 2027-01-01 under ticket d4cd06a3-8af6-4cab-b9de-4e1cf47f123b
   of the metio store: this point said that the nonce commits to the
   composite fingerprint, the SHA-256 of the raw key. The code hashes the
   key's type with its blob, which is the better value: one rule covers
   every key type, and the same blob under two types gives two
   commitments.

3. **No toggle.** tik has no `signatures.edn`, no `pq-signers`, no
   `TIK_PQ_KEY` and no flag or setting that admits an event on a
   classical signature. A write without a composite key is refused
   before anything is stored, so tik writes no unsigned events at all;
   `tik init` generates a composite key and registers its actor. A store
   that holds only classical signatures and no migration anchor derives
   nothing: removing a file can only take credit away, never lower what
   a signature has to be. *Amended by ADR 0068:* tik writes no event that
   nothing covers. A verdict of `tik review --batch` carries no signature
   of its own, and the composite signature of its delegation covers it by
   its SHA-512 digest. A policy file was declined because the q04
   gap analysis found that deleting ADR 0036's `signatures.edn`
   downgraded verification to classical without any trace outside the
   store.

4. **A dedicated key, generated as one composite.** `tik key generate`
   generates both halves together and writes one file: PEM `PRIVATE
   KEY`, a PKCS#8 structure with the composite OID whose private key is
   the RFC 10073 encoding (ML-DSA seed ‖ P-384 `ECPrivateKey`), mode
   0600, refused when group or others may read it. `TIK_KEY` names that
   file; an OpenSSH key there, an `ecdsa-sha2-nistp384` key included, is
   refused with a pointer to `tik key generate`.
   Neither half is used outside the composite, which RFC 10073 requires
   and BSI TR-02102-1 §5.3.4 asks of hybrid key material. Converting an
   existing Ed25519 SSH key into the classical half was declined: that
   key signs kajero records and, for the maintainer, git commits on its
   own, which is the reuse both documents forbid. `ssh-agent` cannot
   hold a composite key, so the plan of ADR 0038 to sign through
   `ssh-agent` gives way to a key file in a private runtime directory or
   a signer process of tik's own.

5. **Keys are registered in `actors`.** A line reads
   `<actor> namespaces="tik-event,tik-process" mldsa87-p384 <base64 composite public key> [comment]`.
   Namespaces are listed exactly; patterns such as `tik-*` are refused
   for composite keys, so a key gains `tik-witness` or `tik-anchor` only
   by naming it. After a store's migration its `ssh-ed25519` lines are
   removed, and `actors` stops being an `ssh-keygen` allowed-signers
   file, which removes the reason ADR 0036 kept post-quantum keys in a
   separate `pq-signers` file. A separate registry was declined: two
   files that must agree about who an actor is are one more way for them
   to disagree.

6. **Derivation credits only covered events.** Before the reducer runs,
   a filter keeps the events that a composite signature by their own
   actor covers (a verifying `.csig.` whose key `actors` grants that
   actor in `tik-event`, directly or through a binding or delegation
   that is itself covered), or that the store's migration anchor lists
   as verified, or (ADR 0068) whose SHA-512 a covered delegation by the
   same actor names. Every other event stays in the log (ADR 0011) and
   contributes nothing; `tik explain` and `tik verify` name it as
   uncovered. `[:signed-by role path]` then means what ADR 0010 says,
   signature plus role, which the code does not do today (kajero
   4362f38c: ticket 5bebbb61 derives `:abandoned` through an unsigned
   event). The kernel stays signature-agnostic, so the Lean model and
   the TLA+ specification hold over the filtered set unchanged.
   Derivation remains a pure function of the store's content, now
   including sidecars, `actors` and the anchor, so ADR 0013 holds; the
   derivation cache of ADR 0052 adds those to its key. Running `tik
   verify` in every gate instead was declined: every gate would have to
   remember it, and `tik status` would keep showing stages verification
   refuses. The cost of verifying on derive, with verdicts cached per
   event id, sidecar name and `actors` digest, is measured by research
   question q20 before the ticket lands.

7. **The algorithm set stays closed, and the content hash stays
   SHA-256.** Point 1 and point 8 of ADR 0036 survive: a verifier
   implements exactly the algorithms and hashes of the format versions
   it knows and never dispatches on a tag it is handed. The composite is
   the only signature algorithm, so a later change (another composite, or
   a hash-based signature for long-lived roots once research question q06
   answers) is a new table row and a version step, never a negotiation.

8. **Existing stores migrate through one signed anchor.** `tik migrate
   composite` is the only verb that still reads SSHSIG. It verifies every
   event without a composite signature against `actors` as it stands,
   and writes `anchors/<instant>.edn`: per ticket, every such event id
   with its verdict (`:verified` with actor and key fingerprint,
   `:unsigned`, or `:failed`), the anchor's instant, and the SHA-256 of
   the `actors` file it used. A witness key (point 9) signs the anchor
   with the composite. Derivation treats an event listed `:verified` as
   covered; `:unsigned` and `:failed` events are not. Before anything is
   signed, `tik migrate composite --dry-run` lists every ticket whose
   stage would change, so the maintainer signs knowing what it does.

   In the metio store at bf4763b8, 680 events in 117 tickets carry no
   signature at all and about 19,800 carry only Ed25519 (kajero
   aeafcb0d). Research question q16 explains where the unsigned events
   came from before the anchor is made; for each batch the maintainer
   decides whether its author signs it classically with `tik sign`, as
   the last classical signature the store receives, or leaves it
   uncredited in the anchor. Re-signing every old event with the
   composite was declined: it needs the live key of every historic
   actor, including another organisation's agent and the GitHub bridge,
   adds about 97 MB of sidecars (20,495 events at up to 4731 bytes), and
   proves no more than the anchor does, since both rest on Ed25519
   verifying at migration time. Keeping classical verification for old
   events was declined because it is the classical path the decision
   removes. Existing `.sig.` and `.witness.` sidecars stay in the store
   (ADR 0017) and are never read after migration.

9. **Witness keys are dedicated, and anchors carry their time.** A
   witness key is a composite key registered with `tik-witness` and
   `tik-anchor` only, held by the maintainer; an actor key cannot
   witness, and claude cannot anchor. Witness marks and anchors carry
   their instant inside the signed body, so a mark made later cannot
   pass as an earlier one without forging ML-DSA-87. Readers pin the
   migration anchor's digest outside the store (`tik verify
   --expect-anchor <sha256>` and the reader's own configuration), and the
   digest is recorded on the migration ticket and in kajero. Time fixed
   outside the store, an RFC 3161 timestamp or a transparency log entry
   over the anchor digest, travels as a detached sidecar of the anchor;
   research question q06 chooses the source, and it can be added later
   without changing the anchor. Giving every `tik-*` signer witness
   power, as ADR 0036's documented pattern did, was declined.

10. **Wrappers hold composite keys.** `tik-claude` reads the
    organisation's composite key from pasejo at
    `tik/<org>/claude-mldsa87-p384` beside the existing
    `tik/<org>/claude`, which signs nothing after migration; the
    algorithm in the path lets a later key live beside it during a
    rotation. `tik-serve` loads the same key into its runtime directory,
    and `tik-review` signs with the maintainer's composite key. A batch
    needs no other key, since its delegation names the events by digest
    (ADR 0068). With `{:delegation {:require-touch true}}` a delegation
    additionally needs an `sk-ssh-ed25519` SSHSIG over the same
    attestation, because no security key the maintainer holds signs
    ML-DSA; that signature adds user presence and never counts without
    the composite. Each actor that writes into a store, the
    `infra.run-claude` actor of the metio store included, registers its
    own composite key there.

11. **Checkable without tik.** The bundle's `verify.sh` verifies
    composite signatures with OpenSSL 3.5 or later: it builds `M'` with
    `openssl dgst -sha512`, verifies the ML-DSA-87 half with the label as
    context string and the ECDSA P-384 half over `M'` with SHA-384. It
    never passes a signature it cannot check: where the host's `openssl`
    has no ML-DSA, it runs every other check, fails the bundle when one
    fails, and otherwise ends in `bundle: UNCHECKED` with exit status 3.
    The bundle format takes a version
    step (ADR 0025).

12. **The construction lives in briko.** tik and kajero both sign
    through briko, so composite key generation, PEM files, fingerprints,
    signing and verification belong there, parameterised by the RFC
    10073 row, so kajero can adopt the same code (research question q07)
    and the same verifier can test pasejo's vectors as well as the
    RFC's.

## Context

ADR 0036, accepted on 2026-11-23, made post-quantum signatures an
opt-in: a separable ML-DSA-65 sidecar beside the SSHSIG Ed25519
signature, required from a date named in `signatures.edn`, with a
witness anchor at switch-on. It is implemented and switched off in the
metio store, which at bf4763b8 (2026-12-05) has no `pq-signers`, no
`signatures.edn` and no post-quantum sidecars (kajero aeafcb0d).

The q04 gap analysis of the post-quantum research program (kajero
8ef29c69, 4362f38c) found eight gaps, most severe first: derivation and
`[:signed-by]` read no signature at all; the algorithm set is closed to
ML-DSA-65 while CNSA 2.0 requires ML-DSA-87; the classical half is the
actor's shared SSHSIG key in a separable construction unlike pasejo's
composite; every `tik-*` signer can anchor and anchors carry no time;
the policy file is an unpinned store file; 680 events carry no
signature; no wrapper passes `TIK_PQ_KEY`; and process definitions,
witness marks, bindings and the role register have no post-quantum path.

On 2026-12-05 the maintainer decided (kajero b914d579): post-quantum
signatures everywhere, no switch, no environment variable, no policy
file, the classical-only path may be removed; ML-DSA-87; one composite
ML-DSA-87 + Ed25519 signature in the RFC 10073 format pasejo uses,
chosen for security, since a signature counts only when both halves
verify, which guards against a flaw in young ML-DSA implementations.

Read on 2026-12-05 from <https://www.rfc-editor.org/rfc/rfc10073.html>
(RFC 10073, November 2026, Standards Track): the RFC defines 18
composites. Those with ML-DSA-87 pair it with ECDSA P-384, brainpoolP384r1
or P-521, RSA-3072 or RSA-4096 PSS, or Ed448 (`id-MLDSA87-Ed448-SHAKE256`).
Ed25519 appears only with ML-DSA-44 and ML-DSA-65. The q04 answer
recommended "`id-MLDSA87-Ed25519-SHA512` or the ML-DSA-65 variant pasejo
uses"; the first of those does not exist. The RFC requires fresh
component keys per composite key and forbids using a component key
alone or in another composite.

Probed on 2026-12-05 with GraalVM 25.0.4, the JDK tik builds with, in a
scratch program: `KeyPairGenerator` and `Signature` provide ML-DSA-87
(4627-byte signatures), Ed448 (114-byte signatures) and Ed25519, and
`MessageDigest` provides `SHAKE256` with a 64-byte digest. The probe
found no public way to pass a FIPS 204 context string to `ML-DSA`:
there is no `ContextParameterSpec` class and the signature's
`getParameters()` is null. Not verified: whether an internal or later
API accepts one, whether BouncyCastle does so inside tik's native image,
and whether the `openssl pkeyutl` command line takes an ML-DSA context
string. The first implementation ticket answers these.

pasejo signed with `id-MLDSA65-Ed25519-SHA512` (kajero 027cd4b2) and
chose `id-MLDSA87-ECDSA-P384-SHA512` on 2026-12-05 (kajero f1c852d2).
Its research found Ed448 in hardware or non-extractable storage on no
platform it checked, P-384 in hardware on the Android TEE and YubiKeys
and non-extractable in every browser, and only a pre-release, unaudited
Rust implementation of Ed448. tik's keys live in a pasejo store in
software either way, so for tik the hardware finding weighs less than
the reuse of one pairing and one set of vectors.

## Consequences

- Every signed event carries a composite sidecar of 4635 to 4731 bytes
  instead of a short SSHSIG file; ADR 0036 would have added 3309 bytes
  beside it.
- The metio store, and every other store a later tik reads, must be
  migrated before that tik's derivation filter reaches it, or its
  tickets derive nothing. The tickets below order the work so that the
  local services, which run from checkouts of tik's main branch, never
  meet an unmigrated store with the filter in place.
- The infra.run store and personal stores migrate the same way, each by
  its own maintainer; work in the infra.run store goes to infra.run as a
  request.
- Code of ADR 0036 goes away: `tik.pqsig`, `tik.sigpolicy`,
  `signatures.edn`, `pq-signers`, `TIK_PQ_KEY`, `tik anchor` and the
  SSHSIG event path outside `tik migrate composite`. The tik skill and
  the CLI documentation, which describe that code today, change with it.
- ADR 0037's throwaway key, ADR 0038's `ssh-agent` plan and ADR 0039's
  `:pq-key` field and point 8 refer to ADR 0036 and are amended by the
  tickets that touch them.
- Every test that writes events signs them with a composite test key.
- Git commit signatures, which the merge gates check, stay Ed25519;
  research question q10 covers them. kajero's signatures are research
  question q07.

## Alternatives considered

- **ADR 0036 as accepted, with ML-DSA-87.** Keeps a separable sidecar
  that a store can switch off by deleting a file, and leaves derivation
  blind to signatures; the maintainer decided against an opt-in.
- **ML-DSA-87 alone.** Smaller by up to 104 bytes, but rests everything on a
  scheme standardised in 2024; the composite keeps a classical floor if
  an ML-DSA implementation is flawed, which is the reason the maintainer
  gave.
- **SLH-DSA for every object.** Rests on hash assumptions only, but its
  signatures are 7.8 KB or more and signing is slow. It stays a
  candidate for long-lived roots such as the migration anchor, which
  research question q06 weighs; point 7 makes adding it a table row.
- **Gate-side `tik verify` instead of derivation-side credit.** Declined
  in point 6.

## Implementation tickets

In this order, each its own ticket; none is minted by this record.

1. tik: prototype the RFC 10073 composite on the JVM, babashka and native-image against the RFC 10073 vectors, and choose between the JDK and BouncyCastle for the ML-DSA context string (done; it implements `id-MLDSA87-ECDSA-P384-SHA512` only)
2. briko: RFC 10073 composite keys, PEM key files, fingerprints, signing and verification, tested against the RFC's and pasejo's vectors
3. tik: `actors` lines for composite keys with exact namespaces, `tik key generate`, and `TIK_KEY` naming a composite key
4. tik: every write signs its event with the composite and refuses without a key; the server and bundle import verify composite sidecars
5. tik: process definitions, skill manifests, delegations with the optional touch signature, identity bindings, actor proofs and witness marks signed and verified with the composite
6. tik: the evidence bundle's format version and `verify.sh` verify composite signatures and the migration anchor with OpenSSL
7. tik: `tik migrate composite` writes the migration anchor with each event's classical verdict, lists the stage changes in a dry run, and readers pin the anchor digest
8. dotfiles: `tik-claude`, `tik-serve` and `tik-review` sign with composite keys from pasejo and the maintainer's composite key
9. metio store: explain the unsigned events (q16), register composite keys, sign the migration anchor and remove the `ssh-ed25519` lines
10. tik: derivation credits only events a composite signature or the migration anchor covers, with cached verdicts and explain reasons
11. tik: remove ADR 0036's code and the SSHSIG event path outside `tik migrate composite`, and update the skill, the CLI documentation and ADRs 0037 to 0039

The tickets of steps 2 and 3 (cb1c5baa and 34e4b152) were minted while
the scheme was Ed448 and still name it in their intent; they implement
the scheme of point 1.

## Open items

- YubiKey 6, not released when this record was amended, is said to
  add post-quantum keys in hardware. Once Yubico documents it, check
  whether it signs ML-DSA-87, whether it takes the FIPS 204 context
  string RFC 10073 needs, and whether it signs the caller's `M'` rather
  than hashing the message itself. If all three hold, a hardware-held
  maintainer or witness key could sign the ML-DSA-87 half, and the
  security-key SSHSIG of point 10 would no longer be needed for user
  presence.

## Implementation notes

### Ticket 1: the ML-DSA provider (2026-12-05)

`tik.composite` implements `id-MLDSA87-ECDSA-P384-SHA512` (OID
1.3.6.1.5.5.7.6.49), the pairing pasejo uses, which the maintainer chose
for tik on 2026-12-05 in place of `id-MLDSA87-Ed448-SHAKE256`. The
ML-DSA-87 half runs on BouncyCastle (`bcprov-jdk18on` 1.87) on the JVM
and in the native image, and on the `openssl` program (3.5 or later)
under babashka. The ECDSA P-384 half and the SHA-512 pre-hash stay on the
JDK in every runtime, so the two halves of a signature run on separate
implementations and one library's defect cannot forge both. A scheme is a
value the caller names, carrying its label, pre-hash, sizes and classical
half, so another RFC 10073 row would be one more such value; only P-384
is defined. `tik.composite.bc` and `tik.composite.openssl` are the two
ML-DSA backends, and `tik.composite-check` runs one set of expectations
over the RFC 10073 vectors (`test/rfc10073/`, pinned by SHA-256 in
`SOURCE.edn`) on all three runtimes. Nothing writes or derives through it
yet; ticket 2 moves it into briko.

What was checked, with GraalVM 25.0.4, babashka 1.13.229 and OpenSSL
3.5.8 on the development host:

- The JDK's ML-DSA has no public context-string parameter. The only
  entry that takes one is the internal
  `sun.security.provider.ML_DSA.signInternal`, which needs
  `--add-exports` and is out of reach under babashka.
- BouncyCastle's `MLDSASigner` takes the context through
  `ParametersWithContext` and verifies both RFC vector signatures
  (`s` and `sWithContext`) on the JVM and in a native image built from
  `tik.composite-check`.
- babashka cannot load BouncyCastle (`Unable to resolve classname`), but
  carries the JDK's ECDSA and SHA-512. `openssl pkeyutl` takes the
  context as `-pkeyopt hexcontext-string:` and the key on stdin, so the
  composite signs and verifies under babashka, and the two backends
  verify each other's signatures.
- The scheme passes every expectation on all three runtimes. The JDK's
  `SHA384withECDSA` produces and checks the DER Ecdsa-Sig-Value RFC 10073
  requires, and takes the RFC 5915 private key once it is wrapped in
  PKCS#8, so the composite signature is 4635 to 4731 bytes.
- No FIPS-validated module offers ML-DSA on the JVM: the approved
  algorithms of BC-FJA 2.1.1 (CMVP certificate 4943, read 2026-12-05)
  do not include ML-DSA, and its tested environments are Java 8 to 21,
  without GraalVM native-image.

### Ticket 3: keys and their registration (2026-12-05)

tik consumes `briko.composite` (briko 2026.12.5170227), and the
prototype of ticket 1 (`tik.composite`, its two backends,
`tik.composite-check` and tik's copy of the RFC vectors) is gone; briko's
tests run the vectors now. `tik.composite-key` adds what is tik's: the key
type `mldsa87-p384`, the closed set of context strings of point 2, the
`actors` grammar of point 5 and refusals that name what a key file holds
instead (an OpenSSH key of any type, a classical PKCS#8 key, a public key
line). `tik key generate <file>` writes one key file through briko and
prints the public key line; `tik key public` reads one from a file,
`--key` or `TIK_KEY`. `tik actor add … --namespaces` registers a composite
key and `tik actor check` reports composite lines that grant nothing.

Decided in this ticket, most secure first:

- A namespace outside the closed set is refused, like a pattern, so a
  typo cannot leave a key silently without the grant its owner meant.
- A key named on more than one line grants nothing on any of them,
  rather than the first line winning, so an appended line can neither
  hand a key to another actor nor widen its namespaces.
- `actor add` takes no default namespaces for a composite key, so no key
  gains a context its registrar did not type.
- `key generate` prints the public key line instead of writing a `.pub`
  file beside the key, so it writes exactly one file as point 4 says.

Writes, the server and derivation still sign and verify with SSHSIG and
the OpenSSH key in `TIK_KEY`; ticket 4 switches writes to the composite.
Until then a composite key in `TIK_KEY` is read by `tik key public` only.
A write refuses it before storing anything: SSHSIG signs after the event
is stored, and `ssh-keygen` cannot read a composite key, so without that
check the write would leave an unsigned event behind.

### Ticket 4: every write signs its event (2026-12-05)

Every write signs the event's stored bytes with the composite key in
`--key` or `TIK_KEY` under `tik-event` (`tik.event-signature`) and stores
the signature as `<event-id>.csig.<fingerprint>`. No SSHSIG `.sig.`
sidecar is written for an event any more. A write without a key, with a
file that holds no composite key (an OpenSSH key of any type included),
with a key file others may read, or whose signature fails is refused
before anything is stored. The signature is made first and checked
against the key's own public key, then the event is stored and its
sidecar right after it, since a store refuses a sidecar whose event it
does not hold; a replica names the sidecar in its outbox before the
event, so no push submits the event without its signature.

`tik verify`, `tik.api`, delegations and passkey bindings judge a `.csig.`
sidecar against the composite keys of `actors`: the key the name names
must be registered once, for the event's own actor, with `tik-event`, and
the signature must verify under it. Each broken rule has its own verdict
(`:unknown-key`, `:other-actor`, `:not-granted`, `:bad-signature`,
`:bad-name`). `tik import` checks every event it adds the same way, against
the importing store's `actors` only, and imports nothing when one event
carries no composite signature or one composite signature fails. A multi-store
backend starts a store only when its key is a composite key that the
store's `actors` grants to its actor with `tik-event`; it proves holding
the key by signing a challenge under `tik-actor-proof`, so the proof can
never pass as an event signature.

The same actor proof authenticates connections (`tik.actor-proof`): the
assertion of `tik mcp-auth`, which a client of `/mcp` and every replica
of the sync API sends, is signed with the composite key in `TIK_KEY`
under `tik-actor-proof`, and a server accepts it when a key its `actors`
registers for the claimed actor with `tik-event` verifies it. An OpenSSH
key, and a key an identity binding grants, no longer authenticate a
connection. The admission gate judges `.csig.` sidecars like `tik
verify` and, for a write (a submit, a push to the sync API, `tik import
--verify` and `tik admit`), refuses an event without a composite
signature by its actor. A replica's pull runs the gate as no write, so
it still takes the events its server holds from before this ticket.
`tik prepare` tells the agent to sign with `tik key sign`, which prints
the composite signature of an event file in base64, and `tik submit`
names the sidecar by the key `actors` grants the event's actor under
which the signature verifies, since a composite signature does not name
its key.

`tik review --batch` makes its throwaway key as a composite key in a
private directory removed when the batch ends or the process exits, and
the delegation names `mldsa87-p384 <base64>`. A delegation is trusted
through a composite signature by the delegator as well as through an
SSHSIG one; `{:delegation {:require-touch true}}` still needs a security
key's SSHSIG over the delegation, which a composite key cannot give, so
until ticket 5 adds the touch signature beside the composite such a store
trusts no new batch.

Decided in this ticket, most secure first:

- A write does not ask whether `actors` registers its key. A write by an
  unregistered key stores an event no verifier credits, which costs the
  writer and grants nobody anything, while a registration check would
  need the delegation logic at write time and would refuse the first
  write of a store whose `actors` does not exist yet.
- The signature is made before anything is stored, and the event is
  stored before its sidecar, since a store refuses a sidecar whose event
  it does not hold. A crash between the two leaves an event without its
  signature, which no verifier credits; a replica's outbox names the
  sidecar before the event, so no push submits such an event.
- A connection proof needs the key granted `tik-event` rather than a
  grant of `tik-actor-proof`: the key that may sign an actor's events
  is the key that may speak for the actor, and a second grant per key
  would let an `actors` file grant one without the other. The context
  string still keeps a proof from ever passing as an event signature.
- A replica's pull does not require a composite signature, because the
  stores it pulls from hold events written before this ticket; ticket
  10 decides what derivation credits, and the pull is no write.
- An import refuses an event without a composite signature, since it is
  a write, and an event signed by a key outside the importing store's
  `actors`, since a bundle's own `actors` would let it vouch for itself.
  An event covered only by a delegation is admitted when the importing
  store already holds the trusted delegation, and refused otherwise,
  because the delegation's trust is judged against the importing store
  (ADR 0068).

What still makes SSHSIG signatures with an OpenSSH key until ticket 5:
definition publication (`tik process sign`, `tik review` for unsigned
definitions), witness marks, skill manifests, `tik sign`, and the key an
identity binding binds (`bridge oidc`, `bridge workload`). A server whose
`TIK_KEY` is composite serves its skill manifests unsigned until then. The release workflow records the release with a
workload-bound OpenSSH key, so it cannot record a release once this
ticket ships until ticket 5 lets a binding bind a composite key. The
bundle's `verify.sh` and `tik rederive` count only SSHSIG signatures
until ticket 6. Derivation still reads no signature (ticket 10).

### Ticket 5: the other signed objects (2026-12-15)

Every object tik signs besides an event now signs with the composite key
under its own context string, through `tik.object-signature`, which
signs, checks the signature against the key's own public key before
returning it, and judges a signature against the composite keys of
`actors` (`:verified`, `:unknown-key`, `:not-granted`,
`:not-a-witness`, `:bad-signature` or `:bad-name`).

- **Definitions.** `tik process sign` and `tik review` for an unsigned
  definition sign the `processes/by-hash/` file under `tik-process` and
  write `<hash>.csig.<fingerprint>`. A definition counts as published by
  an actor when `actors` grants that actor the key under `tik-process`;
  minting, pin policies, `tik adopt` and `tik verify` judge publications
  through one function, and `tik gc` keeps both signature forms.
- **Witness marks.** `tik witness` and `tik root --witness` write
  `<head>.cwitness.<fingerprint>` and `roots/<root>.cwitness.<fingerprint>`.
  A mark's bytes are the canonical EDN of its body,
  `{:witness/ticket … :witness/head … :witness/at …}` or
  `{:witness/root … :witness/at …}`, with the base64 signature under
  `:witness/signature`; the signature covers the body without it. A
  reader accepts only that canonical form and only a body naming the
  head or root the sidecar sits beside. A key counts as a witness only
  when `actors` grants it `tik-witness` and nothing outside `tik-witness`
  and `tik-anchor`, so a key that signs events cannot witness them.
  `tik verify`, `tik admit`, the admission gate and bundles check marks
  this way.
- **Skill manifests.** A server whose `TIK_KEY` is composite signs its
  manifests under `tik-skill-manifest` in the format
  `skill-manifest-composite-v1`, whose marker names the actor and the
  key's fingerprint; the signature covers the manifest bytes of briko's
  `skill-manifest-v1`. `tik skill verify` accepts it when `actors` grants
  that key to that actor under `tik-skill-manifest`.
- **Identity bindings.** `bridge oidc` and `bridge workload` bind a
  composite public key line, by default the one of the key in
  `TIK_KEY`, and the token commits to that line. Inside the token's
  window `tik verify` credits the bound key's `tik-event` signatures to
  the bound actor when `actors` does not register the key itself. A key
  bound to two actors grants nothing.
- **Delegation touch.** In a store with
  `{:delegation {:require-touch true}}`, `tik review --batch` needs
  `--touch-key` or `TIK_TOUCH_KEY` naming an `sk-` OpenSSH key that
  `actors` registers for the delegator. Before anything is stored it makes
  the security key's SSHSIG over the delegation's bytes under
  `tik-event` and checks that it is a security key's signature; the
  signature is stored as a `.sig.` sidecar beside the delegation's
  composite one. The delegation's trust is judged as ticket 4 left it:
  the composite signature is required, and the touch is required beside
  it.
- **`tik sign`.** With a composite key it adds the actor's composite
  signature to each of the actor's events that lacks one. With an
  OpenSSH key it still writes an SSHSIG `.sig.` sidecar: that is the
  last classical signature of point 8, for events the migration anchor
  should list as verified.
- **Actor proofs** were done in ticket 4 (`tik.actor-proof`, under
  `tik-actor-proof`).

Decided in this ticket, most secure first:

- Every object writes the composite signature only, and the verifiers
  still read the SSHSIG forms (`.sig.` definition signatures, `.witness.`
  marks, briko's `skill-manifest-v1`) until ticket 11 removes them, so
  stores that have not migrated keep verifying. A key that cannot sign
  the composite publishes, witnesses and signs nothing.
- A witness key must not hold `tik-event` or `tik-process`, rather than
  only needing `tik-witness`: point 9 asks for dedicated keys, and the
  subset rule makes the dedication checkable from `actors` alone.
- The witness instant is inside the signed body rather than a sidecar's
  mtime or name, so a mark cannot be redated without the key.
- The touch is made before anything is stored, so a batch whose touch
  key fails or is not a security key writes no delegation at all.
- The variable `TIK_TOUCH_KEY` is read from the environment and not
  through a store context, since a review never runs inside a multi-store
  backend.

kajero still serves briko's SSHSIG manifests; a composite format for
briko, which kajero could share with tik, is left to briko.

### Ticket 6: the bundle and its verify.sh (2026-12-15)

The evidence bundle is `tik-evidence-bundle` version 2 (ADR 0025). It
carries every `.csig.` sidecar of its events, the `.csig.` sidecars of the
bindings and delegations under `identity/`, and the store's `anchors/`
directory whole. `tik rederive` and `verify.sh` check each event's
`.csig.` sidecar as `tik verify` does: the key its name names is registered once in
`actors`, for the event's own actor, with `tik-event`, and both halves
verify. A key `actors` does not register still counts through a trusted
delegation that names it, and a delegation is trusted through a composite
signature by its actor as well as an SSHSIG one, except where
`delegation.edn` requires a touch. A reader declines a bundle that
declares a version it does not know.

`verify.sh` verifies with OpenSSL 3.5 or later as point 11 says: it builds
`M'` with `openssl dgst -sha512 -binary`, wraps each half of the key in its
SubjectPublicKeyInfo with `printf`, verifies the ML-DSA-87 half with
`openssl pkeyutl -verify -rawin -pkeyopt hexcontext-string:<label>` and the
P-384 half with `openssl dgst -sha384 -verify` against a PEM key. The P-384
half comes first, since one bad half refuses the signature on any host.
When it verifies and the host's OpenSSL lists no ML-DSA-87, the signature
is left unchecked: `verify.sh` counts it, runs every other check, and ends
in `bundle: FAIL` with exit status 1 when one failed and in
`bundle: UNCHECKED` with exit status 3 otherwise. It reads composite
`actors` lines by the rules of `tik.composite-key`: exact namespaces from
the closed set, canonical base64 of 2689 bytes with an uncompressed P-384
point, and no key named on two lines.

The migration anchor is defined here, in `tik.migration-anchor`, so that
ticket 7 writes what both verifiers read. `anchors/<instant>.edn` is the
canonical EDN of `{:anchor/actors :anchor/at :anchor/events
:anchor/format 1}`, named by its own `:anchor/at`; `:anchor/events` maps
every event id to `{:verdict :verified :actor :key}`, `{:verdict
:unsigned}` or `{:verdict :failed}`. A witness key signs the file's bytes
under `tik-anchor` as `anchors/<instant>.csig.<fingerprint>`.

Decided in this ticket, most secure first:

- An anchor signature counts only from a witness key: one `actors` grants
  `tik-anchor` and nothing outside `tik-anchor` and `tik-witness`, as
  point 9 defines it, so a key that also signs events cannot anchor.
- An anchor's verdicts count only once its witness signatures all verify,
  and at least one travels. A reader that pins an anchor
  (`--expect-anchor`, on `verify.sh` and `tik rederive`) fails the bundle
  unless that anchor travels and verifies, and no other anchor covers an
  event; without a pin, every verifying anchor covers and both verifiers
  say that it is unpinned.
- An event that neither a composite signature nor an anchor covers is a
  note naming how many there are, not a failure: its bytes still are what
  they claim, and what it contributes to a derivation is ticket 10's to
  decide. A composite signature that travels and fails is a failure, as an
  SSHSIG one is.
- A missing tool and a forged signature get different answers from
  `verify.sh`, and neither passes. Stock macOS ships LibreSSL, which has
  no ML-DSA, so one verdict for both would call every honest bundle forged
  there. A caller that tests only for a non-zero status still rejects an
  unchecked bundle.
- One map keyed by event id lists every ticket's events, since an event
  id commits to its ticket; both verifiers find an event's verdict
  without parsing per-ticket structure, and the canonical bytes put the
  whole anchor on one line so `verify.sh` reads a verdict with one `grep`.
  A verdict's actor is a principal and its key a token of base64 and
  `:._-`, so neither ever needs escaping. The sorted line format of
  research question q29 (kajero a9437be1) was not adopted: the anchor stays
  the `anchors/<instant>.edn` point 8 names, and how derivation reads it
  fast is ticket 10's.
- `verify.sh` also checks ticket 5's composite witness marks
  (`.cwitness.`) and composite definition publications under
  `tik-process`, so it agrees with `tik rederive`, which judges marks
  through `tik.witness-mark`. It reads a mark as the one canonical line
  `tik.witness-mark` writes, takes the signature out and verifies the
  line without it, so a mark in any other form fails.
- SSHSIG `.sig.` sidecars, `.witness.` countersignatures and SSHSIG
  definition publications are still checked beside the composite ones,
  together with ADR 0036's `.pqsig.`, `.pqwitness.` and `signatures.edn`;
  ticket 11 removes them.

On the Mac mini, whose `openssl` is LibreSSL 3.3.6, `verify.sh`'s `M'`
was checked byte for byte against `briko.composite/message-representative`
and its P-384 half against signatures briko made, under `sh` and `dash`;
the ML-DSA-87 half runs where OpenSSL 3.5 does, as in CI.

### Ticket 7: `tik migrate composite` (2026-12-15)

`tik migrate composite` writes the anchor `tik.migration-anchor` defines.
It reads `actors` once, hashes it into `:anchor/actors`, and judges every
event of every ticket. An event a `.csig.` sidecar covers as its own actor,
directly or through a trusted delegation, as `tik verify` judges it, stays
out of the anchor. Every other event gets the verdict of its `.sig.`
sidecars under the signer view `tik verify` uses (rung 1, live identity
bindings, trusted delegations): `:verified` with the event's actor and the
OpenSSH fingerprint (`SHA256:<base64>`) of the key in the signature that
verified, `:unsigned` without a sidecar, and `:failed` when sidecars exist
and none verifies.

Before it signs, the command derives every ticket twice at the same
instant, over every event and over the events point 6 would credit (those a
composite signature covers, and those the anchor lists `:verified` for the
actor the event names), and lists each ticket whose reached stages differ,
with the stages lost and gained and how many of its events go uncredited.
A ticket whose create event is uncredited reaches nothing. `--dry-run`
stops after the list, and `--edn` prints it as data.

Decided in this ticket, most secure first:

- The witness key is checked before anything is judged: `TIK_KEY` must be
  a composite key `actors` registers as a witness key, so an actor key is
  refused before the store is read. The signature is checked against
  `actors` the way every verifier checks it before anything is written.
- The signature is written before the anchor, and neither replaces an
  existing file: an interrupted run leaves a signature no anchor matches,
  which credits nothing, never an anchor without its signature.
- A replica is refused. The anchor is a store file beside `actors`, not an
  event, and nothing carries a replica's root files to its server.
- Readers pin the digest with `tik verify --expect-anchor <sha256>` or with
  `:anchor` in the store's entry of the host's `stores.edn`. A pin fails
  `verify` unless an anchor of that digest is in the store and all its
  witness signatures verify, and every other anchor is named as crediting
  nothing; without a pin every anchor is checked and named unpinned.
- The derivation filter itself stays with ticket 10: the dry run computes
  what that filter would credit, and `tik verify` still credits every event
  as before.

### Ticket 10: derivation credits only covered events (2026-12-15)

`tik.credit` splits a ticket's events before the reducer runs, and
`ticket-ctx`, the opener of every lens, derives over the credited ones.
An event is credited when the bytes the store holds for it hash to its
id, which is what its signature covers and what the reducer read, and
either a `.csig.` sidecar verifies under a key
`actors` registers for the event's actor with `tik-event` (or under the
key of a trusted delegation that covers the event, as `tik verify`
judges it), or a crediting migration anchor lists the event `:verified`
for that actor. An anchor credits when it reads as a valid anchor under
its own name and its witness signatures all verify; with `:anchor` in the
store's entry of `stores.edn`, only the anchor of that digest credits.
Every other event stays in the log: heads and missing ancestors are read
off the whole log, so a write still names every head as its parent. A
ticket whose create event is uncredited pins no definition and derives
nothing; a single-ticket command says why, and a listing shows it as a
ticket that cannot derive.

Each uncredited event carries its reason as data (`:credit/unaddressed`,
`:credit/unsigned`, `:credit/signature` with each sidecar's verdict,
`:credit/anchor-unsigned`, `:credit/anchor-failed`,
`:credit/anchor-other-actor`). `tik status` prints them and returns them
as `:uncredited`, `tik explain --edn` appends `{:uncredited […]}` after
the stage blocks, `tik log` names them after the timeline, and `tik
verify` notes each one and derives L2 over the credited events. `tik.api`
derives the same way, with an `:anchor` pin on `open-store`, and the
admission gate's frontier check reads the credited events.

The cost question of point 6 (research q20) was answered by q27 (kajero
b60e2936), q29 (a9437be1) and q30 (8408f509): without a persisted cache,
1100 post-migration events add about 3 s to `review --list`, and parsing
the anchor's EDN costs 0.1 to 1.3 s per process. The implementation
follows them:

- Positive verdicts are kept in `.verdict-cache` in the store root, one
  line per sidecar whose signature verified over bytes hashing to its
  event id under the key its name carries. That fact does not depend on
  `actors`, so the grant is looked up on every derive and a removed key
  stops crediting at once; `actors` therefore is not part of a verdict's
  key, which q27's control c6 showed would re-verify every event after
  any change of `actors`. Failed verdicts are never kept. `tik verify`,
  `tik.api` and the bundle never read or write the cache (ADR 0013).
- The anchor is parsed and checked for its canonical form once per
  digest; the cache records the digest, and later processes verify the
  witness signatures and read the verdicts out of the canonical bytes
  with one pattern, as `verify.sh` does.
- `.derived-cache.json` keys a row on every file name of the ticket's
  directory, signature sidecars included, and on a token of `actors`,
  the anchors directory and the reader's pin; the warm cache of ADR 0052
  adds the same token to its salt. A row or record whose credit rests on
  a delegation is never cached, since the identity registry it lives on
  stamps no file of the store root, and a server reads delegations afresh
  on every pass.

Decided in this ticket, most secure first:

- The verdict cache is unsigned. q27 measured a cache signed by a pinned
  local key at no extra cost, but `.derived-cache.json` beside it serves
  derived rows unsigned, so whoever can write the store root can already
  show any stage; a signed verdict cache alone would protect nothing. It
  goes with a signed row cache, which neither ADR 0052 nor this record
  decides.
- The anchor stays the canonical EDN of ticket 6 rather than q29's sorted
  line format or a local binary index: the one-time parse per digest and
  the pattern read leave no per-process parse, and the anchor keeps one
  format for every verifier.
- A ticket whose create event is uncredited is an error for the lens
  rather than a ticket with no stages: its process cannot be chosen by an
  event the store does not credit.

### Ticket 7 follow-up: classical sidecars after the anchor (2026-12-28)

Point 8 says the classical signatures of old events are never read after
the migration, so that `actors` can drop its `ssh-ed25519` lines. `tik
verify`, `tik.api`, admission, the bundle's checks and `verify.sh` judge a
classical sidecar (a `.sig.` over an event, an SSHSIG `.witness.` over a
head) in this order:

1. A crediting anchor lists the event `:verified` for its own actor, the
   sidecar's name carries the fingerprint of the key the anchor recorded,
   its bytes embed that key, and they are at most 4096 bytes: the sidecar
   is not verified. A `.sig.` passes as credited by the anchor; a
   `.witness.` witnesses nobody, which is a note.
2. Otherwise `actors`, live bindings and delegations judge it.
3. A `.sig.` whose key the store names nowhere, on no line of `actors` and
   in no verified identity binding, live or expired, is superseded, and
   passes, when a composite signature of the same event verifies as its
   actor and the name and size hold as in 1. A key the store names is one
   a reader can judge, so its signature has to verify.
4. Every other one fails.

`tik.credit/classical-cover` is the one implementation of 1 that the
in-process verifiers and admission share. `verify.sh` checks the name
against the anchor and the size, and does not parse the embedded key.

Decided in this ticket, most secure first:

- A connection cannot store a classical sidecar nobody verified. Admission
  applies 1 and 3 only for callers that copy what a store already holds: a
  replica's pull, direct mode's check store, an import, and the judgement
  of stored history. A submit, a push and a local write refuse as before,
  so a client cannot fill a store with junk under credited names.
- For `signatures.edn` the anchor's entry counts as the event's
  `ssh-ed25519` signature, and the sidecar never does. The witness signed
  that this signature verified at the migration, so a policy that requires
  it holds without the key, and a planted sidecar adds nothing. A
  superseded sidecar counts for nothing.
- Direct mode's private check store is named by no entry of `stores.edn`,
  so the acting entry's `:anchor` is bound around the check, and `tik
  verify` there pins what the entry pins.

Definition publications are not covered: the anchor lists events only, and
an SSHSIG publication verifies only while `actors` holds its key.

### The ECDSA nonce

The P-384 half keeps the JDK's ECDSA, which draws each nonce from a
`SecureRandom`: two signatures over the same input with the same key
differ, on the JVM and under babashka, and the JDK offers no RFC 6979
derivation. BouncyCastle derives the nonce by RFC 6979 through
`HMacDSAKCalculator` (two signatures equal), so deterministic nonces would
put both halves on BouncyCastle and give up the separate implementations,
while babashka would still sign with the JDK's random nonce. A hedged
nonce (RFC 6979 with added randomness) was not checked in either library.

The trade-off is a dependency on the random source. A source that repeats
or biases nonces can leak the P-384 private key from its signatures, which
breaks the classical half. The ML-DSA-87 half signs hedged and stays
secure with a failed random source, so the composite still holds as long
as ML-DSA-87 does; a P-384 key that signed under a suspect source is
rotated all the same.

### Alternatives for the providers

Ranked most secure first, then most reusable, then fastest:

- BouncyCastle for the ML-DSA half, the JDK for the ECDSA half and the
  pre-hash, `openssl` under babashka, chosen: a maintained public API with
  the context string, independent implementations for the two halves, and
  one construction that runs in all three runtimes.
- BouncyCastle for both halves: RFC 6979 nonces for P-384, but a single
  defect could then affect both halves, and babashka would still need the
  JDK's ECDSA.
- BouncyCastle's own composite signature (JCA, checked for the
  Ed448 row, OID 1.3.6.1.5.5.7.6.51, only): verifies both RFC vector
  signatures in 1.87, but runs both halves on BouncyCastle and is reached
  through a registered JCA provider; it can serve as a second verifier in
  briko's tests.
- The JDK's internal `signInternal`: an unsupported API that can change
  in any update, needs module flags and reflection, and cannot run under
  babashka.
- BC-FJA, the FIPS-validated BouncyCastle: its validation covers no
  ML-DSA and none of tik's runtimes, so it would add no assurance.
- `openssl` everywhere: one subprocess per signature, the key passed
  through a pipe, and a dependency on OpenSSL 3.5 on every host; kept for
  babashka and for the bundle's `verify.sh`, where no JVM runs.
