---
type: decision
status: proposed
date: 2026-12-15
title: A browser writes with a short-lived composite key its actor delegated to it, and every write also carries a user-verified passkey assertion over the event
supersedes: null
---

# ADR 0058: A browser writes with a delegated composite key and a passkey assertion per event

## Decision

Proposed on 2026-12-15 under ticket 1cb1d13e of the metio store. Not
accepted and not implemented. It decides the browser write path that
ADR 0047 left as a proposal ("Writes from the browser") and that
ADR 0050 part 5 assigns to the browser, and it replaces that proposal.
It was written against tik origin/main 5c037a9a, the composite branch
`feat/composite-event-signatures` (32dcab74, not merged) and the
register branch stack of ticket 75ae4dbe-ce1e-4646-9ed0-69637395b53b (not merged). It builds on
ADR 0059, proposed the same day, for the shape of a delegation to a
short-lived key. Each choice names the alternatives, ranked by security
first, then extensibility and re-use, then performance; what this
record could not check is listed under "Unverified".

**A person writes from the board with a composite key the browser
generates for one session and the person's own long-lived key
delegates to it. Every event the browser signs carries two signatures:
the composite one by the session key, which is what makes the event
count under ADR 0055, and a user-verified WebAuthn assertion over the
event by a passkey the person bound, which proves that a person
approved this event at the authenticator. An event counts only when
both verify. The server composes events and stores them, and holds no
key at any point; the delegation is signed on the person's own machine,
after the person compared a code the browser shows with the one the
CLI prints.**

### 1. The session key

**On sign-in, `board.js` generates a composite key pair of the RFC 10073
row ADR 0055 fixes (`id-MLDSA87-ECDSA-P384-SHA512`) in the page. The
P-384 half is a non-extractable WebCrypto key. The ML-DSA-87 half comes
from a JavaScript implementation that the board serves from its own
origin, because the board's policy loads no script from anywhere else
(`script-src 'self'`, `csp` in `cli/tik/board_http.clj`). The private
halves live in the origin's IndexedDB; the ML-DSA-87 seed is stored
encrypted under an AES-GCM key derived from the passkey's WebAuthn PRF
output, so the key at rest opens only after a user-verified ceremony.
Where the browser or the authenticator offers no PRF, the seed stays in
the tab's memory, and a reload needs a new delegation.**

- The key signs only events (context `tik-event`) and the connection
  assertions of ADR 0038 (context `tik-actor-proof`), each through the
  composite construction of ADR 0055 point 1. WebCrypto returns ECDSA
  signatures as `r ‖ s`; the board converts them to the DER
  `Ecdsa-Sig-Value` RFC 10073 requires.
- The key is never sent anywhere except its public half. Logging out
  deletes it from IndexedDB, and so does an expired delegation.
- The ML-DSA-87 half is extractable by script running in the origin
  while the tab holds it, which WebCrypto's non-extractable keys would
  prevent if WebCrypto offered ML-DSA (see "Unverified"). Point 3 is
  what keeps such script from writing silently.

### 2. The delegation and its enrolment

**The session key speaks for the actor through a session delegation of
ADR 0059 whose body adds `:session/passkey`, the credential id of the
passkey that must approve each event, and `:session/origin`, the board's
origin. It is signed by a key `actors` grants the actor (or, once
ADR 0060 lands, a key the register grants), never by a key that is
itself delegated or bound through rung 2. Its window is at most eight
hours, the life of a board session (ADR 0047 point 5).**

The enrolment runs between the browser and the person's own CLI, with
the server only carrying the public key:

1. Signed in with a passkey, the browser posts its session public key
   to `/s/<store>/session/enrol`. The server keeps it in memory for ten
   minutes, at most four per actor, and answers with an enrolment id.
   Nothing is stored in the log.
2. The browser shows a comparison code: the first 80 bits of the SHA-256
   fingerprint of the composite public key, in five groups of four
   base32 characters.
3. On a machine holding the actor's key, `tik session grant --browser`
   lists the pending enrolments of its own actor, authenticated by its
   connection assertion, and prints each code. The person confirms the
   one the browser shows, and the CLI signs the delegation, under the
   touch rule of ADR 0055 point 10 where the store sets one, and submits
   it.
4. The browser learns from its next request that the delegation is
   stored, and the write controls appear.

A server that substituted a key of its own into step 1 would receive a
delegation to that key. Comparing the code on both screens is what
exposes the substitution; without it the server could write as anyone
who enrols through it.

### 3. A write

**Each write is composed by the server, checked and signed twice in the
browser, and checked again on admission.**

1. The browser sends the intent to `prepare` (ADR 0038 point 3, the
   `tik_prepare` tool of `cli/tik/mcp.clj` today), which refuses it
   unless the frontier admits it for the session's actor, and returns
   the event's canonical bytes.
2. `board.js` parses the bytes with a reader for event maps and signs
   nothing unless the ticket, the event type, the fact path and the
   value equal the intent it sent and the actor is the session's actor.
   A server that answered other bytes would otherwise have the person
   sign a fact they never saw. The parents are the server's choice and
   cannot be checked by the browser; a wrong parent set changes what the
   event claims to have seen and nothing it asserts.
3. The session key signs the bytes; the sidecar is `<id>.csig.<fpr>`
   with the session key's fingerprint, as ADR 0055 point 2 names it.
4. The browser runs a WebAuthn `get` ceremony with user verification
   required, for the credential the delegation names, whose challenge is
   the 32-byte SHA-256 of the event's stored bytes, that is the digest
   the event id names. The assertion is stored as the sidecar
   `<id>.wauthn.<fpr>`, where `<fpr>` is the hex SHA-256 of the
   credential id; it holds the credential id, `authenticatorData`,
   `clientDataJSON` and the signature as canonical EDN with byte
   strings.
5. `submit` receives the event and both sidecars. Admission (ADR 0050
   part 3, `tik.admit`) checks the composite against the session key
   the delegation names, the delegation as ADR 0059 point 4 does, and
   the assertion as below, and refuses on the first failure. It also
   refuses an assertion whose signature counter does not exceed the last
   one this server saw for the credential, as ADR 0047 point 5 does for
   sign-in; the counter is server state and enters no derivation.

**An event signed by a browser session key counts only when its
assertion sidecar verifies.** The check runs wherever the composite is
checked, in admission, in the derivation filter of ADR 0055 point 6 and
in `tik verify`: the signature verifies over `authenticatorData ‖
SHA-256(clientDataJSON)` for the COSE key the actor's passkey binding
(ADR 0047, `tik.passkey`) holds at the event's claimed instant;
`clientDataJSON` has type `webauthn.get`, the event digest as its
challenge and the delegation's `:session/origin` as its origin; the
relying-party hash in `authenticatorData` is that origin's host; and the
UP and UV flags are set. The assertion never makes an event count on
its own: it is classical (ES256 or EdDSA, ADR 0047 point 4), and
ADR 0055 point 3 admits no classical-only path.

A batch from the browser costs one ceremony per event. ADR 0037's batch
delegation stays the batch path, through `tik-review` on the
maintainer's machine.

### 4. Facts reserved for humans

**A browser write discharges a guard on a role a definition reserves for
humans (ADR 0039 point 6) when the session delegation is signed by a key
`[:register :humans]` pins for the actor and the event's assertion
verifies for a passkey the same actor bound.** The pinned key authorised
the session, and the user-verified assertion shows that a person
approved this event at that moment, which is the property ADR 0039
reserves those facts for. An agent session of ADR 0059 carries no
assertion and never discharges such a guard.

### 5. Where the write path runs

On loopback the board keeps the relying party `localhost`; on a hosted
TLS listener the relying party is the host of the store's
`:mcp-origin` (ADR 0057 part 2). Every route of the write path passes
the CSRF and header rules of ADR 0047 and, off loopback, the
authentication of ADR 0057 part 2. The enrolment route, `prepare` and
`submit` count against the limits of `tik.limits` like any other
request of the actor.

### Ranked alternatives

1. **Chosen: a delegated composite session key, with a passkey
   assertion per event.** It keeps every credited event under the
   composite signature ADR 0055 requires, roots the browser's authority
   in a key the actor holds, and needs a person at the authenticator for
   every event, so script injected into the board can at most ask for a
   ceremony the person sees. It reuses ADR 0059's delegation, ADR 0047's
   passkey bindings and WebAuthn verifier, and ADR 0038's `prepare` and
   `submit`.
2. **WebAuthn alone, as ADR 0047 proposed.** Each event carries only the
   assertion. The signature is ES256 or EdDSA, the only algorithms the
   authenticators tik accepts offer, so every browser write would be a
   classical-only signature, which ADR 0055 point 3 removes. Declined as
   the credit; kept as the presence half of option 1. If an authenticator
   later signs the ML-DSA-87 half (ADR 0055 "Open items", YubiKey 6), the
   assertion could carry both halves and the session key could go.
3. **A browser-held key bound through `tik bridge oidc`.** The browser
   generates a key, logs in to the store's issuer with the key's
   commitment as nonce (ADR 0035), and appends a rung-2 binding
   (ADR 0023). The browser's authority then rests on the issuer: whoever
   controls the person's account at the issuer, or the issuer itself,
   binds keys for the actor without the actor's key, within the policy
   of `oidc.edn` (ADR 0026). The id-token is signed classically, which
   ADR 0055 point 2 accepts for bindings and which here would be the
   root of every browser write. The key counts only inside the token's
   window (ADR 0026), which the issuer chooses, so a session ends when
   the token does. Every store would need an issuer and a binding policy
   per person, and the bridge's device and password grants
   (`cli/tik/oidc.clj`) have no browser flow. Declined for people who
   hold a key of their own; rung-2 bindings stay the path for workloads
   (ADR 0028).
4. **A delegated session key without a per-event assertion.** One
   ceremony per session instead of per event. Script running in the
   board's origin, through a flaw in the board or a browser extension
   with access to the page, could sign every event the delegation allows
   for the whole window, and nothing in the record would tell those
   events from the person's. Declined as the rule; open choice 2 asks
   whether an authority may waive the assertion for listed fact paths.
5. **The server signs after a passkey sign-in.** Ruled out by
   ADR 0038 point 2.

## Context

### What exists on origin/main

- The board signs a person in with a user-verified passkey bound by the
  actor's own signed attestation (`tik.passkey`, `tik.webauthn`,
  `cli/tik/board_http.clj`); `tik.webauthn` refuses an assertion without
  the UV flag. Sessions select whose work the board shows and nothing
  else. The relying party is fixed to `localhost` (`rp-id`,
  `cli/tik/passkey.clj`).
- `/board.js`, served from `cli/tik/board.clj`, is the only script and
  runs the ceremonies.
- `tik_prepare` and `tik_submit` let an agent write without the server
  holding its key (`cli/tik/mcp.clj`, `tik.submit`), and `tik.admit`
  judges every event before it is stored.
- Delegations follow ADR 0037 only: `tik.delegation` caps the window at
  five minutes (`max-window`), scopes to ticket heads and credits fact
  assertions; `tik.delegation-trust` trusts one only through a rung-1
  key in `actors`.
- Events are still signed with SSHSIG on origin/main; the composite of
  ADR 0055 is on `feat/composite-event-signatures`, where connection
  assertions are actor proofs in the context `tik-actor-proof`
  (`cli/tik/mcp_auth.clj` on that branch).

### What constrains the choice

ADR 0038 keeps every key out of the server. ADR 0055 requires one
composite signature on every credited event and offers no classical
path. ADR 0039 reserves some facts for humans and asks for a signature
by a pinned key. The authenticators a person holds today sign ES256 or
EdDSA only, and the composite's ML-DSA-87 half has to live somewhere a
browser can reach.

## Resolved choices

These follow from accepted records and are not reopened here:

1. **No server key** (ADR 0038).
2. **One composite signature on every credited event** (ADR 0055).
3. **The passkey binding is the actor's signed attestation**, never
   server state (ADR 0047 point 3).

## Open choices

Each carries a recommendation for the maintainer.

1. **The fallback without PRF.** Recommended: allow the memory-only key,
   which costs a new delegation per tab, and never store an unwrapped
   seed.
2. **A waiver of the per-event assertion.** Recommended: none in the
   first version. If one is wanted, it is a register fact an authority
   signs, listing fact paths of roles that do not admit `:humans` only.
3. **The delegation window.** Recommended: eight hours, as proposed; a
   shorter window costs another `tik session grant` per working day.
4. **People without a CLI.** A hosted tenant may have members who never
   run `tik`. Recommended: their long-lived key is a composite key the
   browser generates once, granted by a register authority under
   ADR 0060 and stored under the passkey's PRF like a session key; the
   rest of this record applies unchanged, with that key signing the
   session delegations.
5. **The ML-DSA-87 implementation in the board.** Recommended: a
   dependency-free JavaScript implementation, vendored with its licence
   and checked against the RFC 10073 vectors in the test suite, chosen
   by the implementation ticket.

## Unverified

- Whether any browser offers ML-DSA in WebCrypto; this record assumes
  none does and generates the half in script.
- Which browsers and authenticators support the WebAuthn PRF extension,
  the YubiKey 5 the maintainer uses included; neither was checked for
  this record.
- How long a JavaScript ML-DSA-87 signature takes in a browser; no
  measurement was made.
- Whether a WebAssembly build would need `'wasm-unsafe-eval'` in the
  board's policy; a pure JavaScript implementation avoids the question.
- Whether the bundle's `verify.sh` can check an assertion with OpenSSL
  and coreutils; reading the challenge and origin out of
  `clientDataJSON` needs a JSON field extraction that the script does
  not do today.

## Consequences

- The board gains a write path, an enrolment route and a JavaScript
  composite signer; its policy stays `script-src 'self'`.
- A new sidecar kind, `.wauthn.`, joins the store, the wire (ADR 0050
  part 2), admission, the derivation filter, `tik verify`, the bundle
  format (ADR 0025, a version step) and its `verify.sh`.
- `tik session grant --browser` joins the CLI, on top of ADR 0059's
  `tik session`.
- A person writes from the browser after one grant per session and one
  ceremony per event; batch reviews stay on `tik-review`.

## Tests an implementation needs

- A browser write with a valid composite and assertion is admitted and
  counts; each of these makes it count for nothing and be refused on
  admission: the assertion missing, signed by another credential,
  without UV, without UP, with another challenge, with another origin,
  with another relying-party hash; the composite by a key no delegation
  names; the delegation expired at the event's claimed instant.
- A replayed assertion with the same counter is refused by the server
  and still verifies in `tik verify`, which keeps no counter.
- The enrolment: a pending key expires after ten minutes; a fifth
  enrolment for one actor is refused; `tik session grant` lists only its
  own actor's enrolments; a substituted key shows another code.
- `board.js` refuses to sign bytes whose ticket, type, path, value or
  actor differ from the intent (a test with a server double).
- A `:humans` guard is discharged by a browser write whose delegation a
  pinned key signed, and not by one whose delegation an unpinned
  `actors` key signed, nor by an agent session's event.
- The JavaScript composite verifies the RFC 10073 vectors, and the
  server verifies a signature the browser made (one end-to-end test in a
  headless browser).
- A bundle holding a browser-written event fails `verify.sh` and
  `tik rederive` when its assertion sidecar is removed or altered.
