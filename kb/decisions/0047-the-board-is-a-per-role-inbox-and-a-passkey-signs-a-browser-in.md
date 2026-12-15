---
type: decision
status: accepted
date: 2026-12-02
title: The served board is a per-role inbox derived by tik next's own code, and a user-verified passkey bound by the actor's signed attestation signs a browser in
supersedes: null
---

# ADR 0047: The board is a per-role inbox, and a passkey signs a browser in

## Decision

Proposed on 2026-12-02 and accepted by the maintainer on 2026-12-13. It is implemented in
`tik.next` (`work`, `admits?`, `role-index`), `tik.board`,
`tik.board-http`, `tik.webauthn` and `tik.passkey`, under ticket 3de6e7df
of the metio store. The write path from the browser is not implemented;
"Writes from the browser" below is its proposal. Choices are ranked by
security first, then extensibility and re-use, then performance.

**`tik serve` answers `/` with the work each role can do now: a narrow
column of roles, each with the number of tickets holding an action that
role can take, and a main column with those tickets, their derived stage,
the actions open to the selected role and a link to their explanation.
The board derives this with the same pure functions `tik next` uses. On
loopback, a browser signs in with a WebAuthn passkey that requires user
verification, and the passkey counts only after its actor signed a binding
to it with the actor's own registered key. The server holds no key, and a
session only selects which actor's work the board shows.**

### The view

1. **One derivation.** `tik.next/work` filters the per-ticket
   contributions for a selection (an actor, a role, work no role
   restricts, or everything) and is what `tik.next/inbox` groups into
   items. `tik.next/admits?` is the one predicate behind it, built on
   `admissible?`, which the MCP write gate also uses. `tik.inspect/inbox-tickets`
   gathers the contributions for `tik next` and for the board alike. A
   test pins that the inbox and `work` list the same `[ticket action]`
   pairs for every actor and role. A parallel implementation in the
   board was rejected: two derivations of "what can X do" drift, and
   the board would then promise work the gate refuses.

2. **What a count means.** A role's number is the count of unblocked,
   unsettled tickets holding at least one action restricted to that role.
   "Your work" counts the tickets with an action the signed-in actor may
   take, through any role or because no role restricts it, minus the
   four-eyes ties that actor cannot break. "Open to anyone" counts the
   tickets with an action no role restricts. A ticket counts once however
   many actions it holds. Every role a live ticket's register names is
   listed, a role without work with a zero, so an idle role reads as idle
   and not as unknown.

3. **Blocked and unreachable work.**
   - A ticket whose `[:link :depends-on]` upstream has not settled is
     listed under "Blocked on another ticket", below the open work, with
     its upstream linked; it is left out of every count. `tik next`
     leaves it out of the inbox and reports it as blocked. Hiding it from
     the board was rejected because an operator then cannot see why a
     role's queue looks empty.
   - A stage that waits on time or on an earlier stage offers no action
     to anyone, so it appears only as a count in the footer, as
     `tik next` reports it under "waiting".
   - Settled tickets are left out and counted in the footer.
   - A role with no members still lists its work and says nobody can do
     it.

4. **Order.** Tickets are listed quietest first, by the time since their
   last event (the inbox's attention debt), then by id. Ordering by
   unlock count, as `tik next` orders actions, was rejected for the board
   because it ranks actions and the board lists tickets.

5. **Stable URLs and data twins.** A view is a query string: `/?role=<role>`,
   `/?who=anyone`, `/?who=me`, `/?who=all`, with `roles=mine|all` for the
   roles column. Every view has `/inbox.edn` and `/inbox.json` twins with
   the same parameters and status. A role the store does not have answers
   404 and `who=me` without a session answers 401, so a shared link never
   silently shows something else. `/tickets.edn` and `/explain/<id>.edn`
   stay as they are, the full board moves to `/board`, and
   `/explain/<id>` renders `tik explain` as a page. The read-only views
   load no script; only the sign-in and passkey pages load `board.js`.

### Sign-in

1. **A passkey with user verification.** Both ceremonies request and
   check user presence and user verification (the UP and UV flags), so a
   sign-in needs the security key's touch and its PIN or biometric. A
   local process can reach 127.0.0.1 and send any header, but it cannot
   produce that signature: the private key never leaves the
   authenticator, and the authenticator demands the PIN for every
   assertion. A token in a file, a link printed to the journal, or a
   cookie issued without a ceremony would each be readable by such a
   process and were rejected as proof.

2. **Relying party `localhost`.** WebAuthn accepts a host name as RP ID
   and never an IP address, so the board's RP ID is `localhost` and the
   expected origin `http://localhost:<port>`, which browsers treat as a
   secure context. The sign-in page reached as 127.0.0.1 offers no
   ceremony and links to the localhost address instead. A server bound
   to a non-loopback address offers no sign-in at all: its readers' own
   `localhost` is another machine.

3. **Binding.** The CLI's `tik passkey bind <registry> <credential-id>
   <public-key>` appends an attestation to an identity-registry ticket
   naming the actor, the credential id, its COSE public key and the RP ID.
   It counts only when its event carries a signature by the actor it
   names, verified against `actors` and the keys a binding grants
   (ADR 0023), so a passkey speaks for an actor only after that actor's
   own key said so. The actor's key may be an `ed25519-sk` key on the
   same security key; tik already signs with one. A trusted revocation
   (`tik passkey revoke`) by the same actor removes the credential, and a
   credential two actors bind belongs to nobody. The `/passkey` page runs
   the registration ceremony and only prints this command; it stores
   nothing. Storing credentials server-side, as pasejo does, was rejected
   because it makes the server the authority for who a key is, which
   ADR 0038 assigns to signatures in the log.

4. **What is accepted.** ES256 on P-256 and EdDSA on Ed25519, the two
   algorithms a YubiKey 5 offers. Attestation is not judged: the
   actor's signed binding is what vouches for the credential. The CBOR
   reader refuses floats, tags, indefinite lengths, duplicate map keys and
   nesting deeper than eight levels.

5. **Sessions.** A successful assertion opens a session for the bound
    actor, kept in memory for eight hours. The session cookie is
    host-only, `HttpOnly`, `SameSite=Strict` and scoped to the store's
    path (`/s/<store>/` below a multi-store backend), and it carries no
    `Secure` flag, because the board is served over plain HTTP on
    loopback. A challenge is single-use, expires after two minutes, and
    at most 256 are outstanding. The signature counter of each credential
    is remembered and a counter that does not increase is refused, as a
    cloned authenticator's would be. A restart forgets every session.
    Until the write path exists a session only selects the actor's own
    view, and every other view is open to anyone who can reach the
    board, as it always was.

### Request hardening

1. **DNS rebinding.** On loopback, every request's `Host` must name
    `localhost` or the bound address with the port (421 otherwise), and
    a cross-site `Origin` is refused (403), through the guard every route
    of `tik serve` already passes.

2. **CSRF.** Every POST must carry `Origin: http://localhost:<port>`,
    `Sec-Fetch-Site: same-origin`, and a random token that equals the
    `tik_csrf` cookie, sent as the `X-Tik-CSRF` header or the `csrf`
    form field, compared in constant time. The token is minted on the
    first page load, rotated on sign-in, and is `HttpOnly`; pages hand it
    to the script through a meta element.

3. **Response headers.** Every response carries
    `Content-Security-Policy: default-src 'none'; script-src 'self';
    style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self';
    base-uri 'none'; frame-ancestors 'none'`, plus `nosniff`,
    `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy` and
    `Cross-Origin-Resource-Policy: same-origin`, and `Cache-Control:
    no-store`. `/board` keeps its inline stylesheet so `tik board` writes
    one standalone file; its policy allows that stylesheet and no script.
    Nothing is loaded from another origin, fonts included.

4. **Key custody.** The board holds no key. The keys in play are the
    authenticator's, which never leaves it, and the actor's tik key,
    which signs the binding on the actor's machine. Session ids and CSRF
    tokens are random values, are never logged, and are never derived
    from a key. The serve process's `TIK_KEY` signs MCP writes as before
    and is never exposed to the board's routes.

### Writes from the browser (proposal, not implemented)

1. Each write carries its own WebAuthn assertion over the event:
    - the server composes the event for an intent the frontier admits for
      the session's actor, as ADR 0038 `prepare` does, and uses the hash
      of its canonical bytes as the WebAuthn challenge;
    - the browser asks the authenticator for an assertion, so the
      signature covers `authenticatorData || SHA-256(clientDataJSON)`,
      whose `challenge` is the event hash;
    - the server stores the event with a new sidecar kind holding the
      credential id, `authenticatorData`, `clientDataJSON` and the
      signature, and `tik verify`, bundles and `verify.sh` accept it when
      the credential's binding by that actor holds at the event's claimed
      instant.

    A server that signs as the maintainer after a passkey session was
    rejected: it would hold a key able to forge every event of that
    actor, which ADR 0038 rules out. The sidecar needs a verifier in
    `tik verify`, in the bundle format (ADR 0025) and in the bundle's
    `verify.sh`, whose signature checks go through `ssh-keygen`, which
    reads SSHSIG signatures and not a bare WebAuthn assertion; that is
    why it is its own change.

### Relation to pasejo

1. pasejo's server (`crates/pasejo-server-core/src/passkeys.rs` on
    metio/pasejo origin/main 7b47f11) verifies through the Rust
    `webauthn_rp` crate and keeps credentials in its database per
    account, with sealed ceremony state so issuing a challenge writes
    nothing. tik cannot reuse that code. It reuses the rule set:
    origin and RP ID, a single-use challenge, UP and UV, the signature,
    and a counter that does not go backwards. tik differs where its trust
    model differs: credentials are bound by signed events and never
    stored by the server, challenges live in memory because a sealing key
    would be a server secret, the user handle is not used because the
    credential id selects the binding, and ES384 and RSA are not offered.

## Consequences

- `/` of `tik serve` changes from the full board to the inbox; the full
  board is at `/board`. `/tickets.edn` and `/explain/<id>.edn` keep their
  contract.
- The maintainer binds a passkey once per store with
  `tik passkey bind`, signed by their key. Moving the `seb` key itself to
  an `ed25519-sk` key on the same YubiKey is the maintainer's step and
  independent of this change.
- A cached derivation plugs in at `tik.board-http/board-input`, the one
  place the board reads the store.
- The write path above needs its own ticket and its own ADR once
  accepted.
