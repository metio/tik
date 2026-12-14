---
type: decision
status: proposed
date: 2026-12-15
title: An agent session signs with a short-lived composite key its actor's long-lived key delegated to it, credited as that actor only inside the delegation's window and scope, with expiry as the revocation that needs no network
supersedes: null
---

# ADR 0059: An agent session signs with a short-lived key its actor delegated

## Decision

Proposed on 2026-12-15 under ticket 7eeccbaf of the metio store. Not
accepted and not implemented. It decides the delegated short-lived keys
that ADR 0038 deferred to their own record ("Delegated ephemeral keys"
under its alternatives, and resolved question 1, which keeps stable
worker slots until this record). It was written against tik origin/main
5c037a9a, the composite branch `feat/composite-event-signatures`
(32dcab74, not merged), the register branch stack of ticket 75ae4dbe-ce1e-4646-9ed0-69637395b53b
(not merged) and metio/dotfiles origin/main 2704fbc for `tik-session`.
Each choice names the alternatives, ranked by security first, then
extensibility and re-use, then performance; what this record could not
check is listed under "Unverified".

**An actor's long-lived composite key signs a session delegation: an
attestation on the identity registry that names a fresh composite
public key, an expiry, the tickets and the kinds of event the key may
sign, and a label for the session. An event signed by that key counts
as the actor's only when its claimed instant lies inside the window, its
ticket and type lie inside the scope, and the delegation itself is
covered by a key granted to the actor directly. Nothing signed by a
session key can delegate, bind or edit the register. Expiry is the
revocation: a verifier needs nothing but the log to decide, and an
explicit revocation shortens the window for events claimed after it.
`tik-session` mints one delegation per worker session on the Mac mini,
and the worker never reads the long-lived key.**

### 1. The delegation event

```clojure
{:event/type   :attestation/add
 :event/ticket #uuid "<an identity-registry ticket>"
 :event/actor  "claude-worker"
 :event/at     #inst "2026-12-15T09:00:00Z"
 :event/body
 {:claim              :session
  :session/public-key "mldsa87-p384 <base64 composite public key>"
  :session/not-after  #inst "2026-12-15T17:00:00Z"
  :session/label      "tik-7eeccbaf-e809-4e0e-9b7f-a551054cc73a"
  :session/tickets    #{#uuid "7eeccbaf-e809-4e0e-9b7f-a551054cc73a"}
  :session/writes     [[:fact/assert [:pr]] [:fact/assert [:work]]
                       [:attestation/add]]
  :session/contexts   #{"tik-event" "tik-actor-proof"}}}
```

- **The window** opens at the delegation's own `:event/at` and closes at
  `:session/not-after`, at most twelve hours later. A malformed window,
  or one longer than that, covers nothing.
- **`:session/tickets`** is a non-empty set of ticket ids, or `:any`.
  A session that mints a ticket (`[:ticket/create]` in its writes) may
  also write to every ticket whose root event the same session key
  signed, so a worker that opens a follow-up ticket can work on it
  without a wider scope.
- **`:session/writes`** uses the pattern grammar of the write policy
  (`parse-write-policy`, `cli/tik/admit.clj`): `[type]` or
  `[fact-type path-prefix]`. The same grammar in both places means one
  matcher and one set of tests.
- **`:session/contexts`** is a non-empty subset of `tik-event` and
  `tik-actor-proof`, the two ADR 0055 contexts a session can need.
  Every other context of ADR 0055 point 2 (`tik-process`, `tik-witness`,
  `tik-anchor`, `tik-skill-manifest`, `tik-evidence-bundle`) is refused
  in a delegation, so a session key never publishes a definition,
  witnesses or anchors.
- **`:session/label`** names the session for people and logs, and
  carries no authority.
- ADR 0058 adds `:session/passkey` and `:session/origin` for a browser
  session; an agent session carries neither.

The claim is `:session`, beside ADR 0037's `:delegation`, which keeps
its five-minute window, heads scope and touch rule for review batches
unchanged.

### 2. Who may delegate

**A session delegation counts only when a composite signature by a key
granted to its `:event/actor` directly covers it: a line of `actors`
today, a grant in the register once ADR 0060 lands.** A key bound
through rung 2 (ADR 0023), a key another delegation names, and a session
key cannot delegate, so there are no chains, as ADR 0037 point 1 already
rules for its delegations. Where the store requires a security key for
delegations (`{:delegation {:require-touch true}}`,
`tik.delegation-trust/policy`), the rule applies to session delegations
by actors the register declares human; it cannot apply to agents, which
run unattended and hold no security key.

### 3. What a session key may sign

Inside its scope, an event signed by a session key may be any event
type the writes allow, except:

- an attestation on an identity-registry ticket whose claim is
  `:session`, `:delegation`, `:passkey`, `:passkey/revoke` or a key
  binding, so a session can neither extend itself nor create another
  identity path;
- any event on the role-register ticket (ADR 0039), so a session never
  edits membership, humans or grants.

These exclusions hold whatever `:session/writes` says; a delegation
that lists them is not refused, and the listed patterns cover nothing.

### 4. When a session signature counts

**An event `e` with a composite sidecar `<id>.csig.<fpr>` counts as its
actor `a` through a session delegation `d` when every one of these
holds:**

1. `d` is well-formed (point 1) and covered as point 2 requires;
2. `d`'s `:event/actor` is `a`;
3. the fingerprint of `d`'s public key is `<fpr>`, and the composite
   verifies over `e`'s stored bytes in the context `tik-event`, which
   `d`'s contexts list;
4. `e`'s claimed `:event/at` lies inside `d`'s window;
5. `e`'s ticket lies inside `d`'s tickets, or its root event is signed
   by the same session key and counts;
6. `e` matches one of `d`'s writes and none of point 3's exclusions;
7. no covered revocation of `d` (point 6) is claimed at or before
   `e`'s `:event/at`;
8. for a browser session, the passkey assertion of ADR 0058 point 3
   verifies.

This is the "delegation that is itself covered" of ADR 0055 point 6:
the coverage filter before the reducer gains it as one more way an
event is covered. The CLI computes the covered set, the kernel receives
it as it receives the register (ADR 0039 point 3), and the kernel stays
signature-agnostic. Delegations are indexed by the fingerprint of their
session key, so judging an event costs one lookup beside the composite
check every event needs anyway; a delegation's own verdict is cached by
event id, sidecar names and the digest of the grants it was judged
against.

`tik explain` names, for a covered event, the session label it rests on;
for an uncovered one, which condition failed (`:session/expired`,
`:session/out-of-scope`, `:session/revoked`, `:session/chain`).
`tik verify` reports:

| State | Report |
| --- | --- |
| A delegation whose signature does not verify as its actor | FAIL |
| A delegation signed only by a rung-2, delegated or session key | FAIL |
| A malformed delegation, or a window over twelve hours | note: covers nothing |
| An event signed by a session key outside its window or scope | note: admitted, counts for nothing |
| An event credited through a session | note per session, with its label and the number of events |

### 5. The server

**Admission (ADR 0050 part 3, `tik.admit`) applies point 4 in step 3,
and adds two checks by the server's own clock:** an event signed by a
session key is refused when the server's time is more than 60 seconds
before the window opens or after it closes, and when the server holds a
revocation of the delegation. A thief holding a session key after its
expiry can then write nothing through that server, whatever instant the
thief claims. A replica or an import that receives such an event from
elsewhere judges it by claimed time, as point 4 says; a witness
countersignature over the ticket's heads bounds that, as it bounds every
claimed instant (ADR 0012).

**A session key proves its actor on a connection** when its delegation
lists `tik-actor-proof` and is in force by the server's clock. The
connection assertion of ADR 0038 point 4 is then valid for at most
15 minutes and never past the delegation's expiry. On the composite
branch, `tik.mcp-auth` verifies an assertion against the keys `actors`
grants in `tik-event`; it gains the delegated keys as a second source.

The write policy (`write-policy.edn`) applies to the actor as before; a
session narrows what its actor may append and never widens it.

### 6. Revocation without a network

**Expiry is the revocation every verifier applies with no request to
anyone: after `:session/not-after`, nothing the key signs counts for
events claimed later.** An early end is an attestation
`{:claim :session/revoke :session/fingerprint "<fpr>"}` on the identity
registry, covered by a key granted to the delegation's actor or by a
register authority. It counts prospectively, by claimed time, as
ADR 0010 requires. Until a witness countersigns heads after it, a holder
of the stolen key can still sign events backdated into the part of the
window before the revocation; that exposure is ADR 0037's, bounded here
by the window, the scope and the server's clock check of point 5.

### 7. One delegation per session on the Mac mini

**`tik-session start` opens a session key before it starts Claude Code,
and `tik-session end` revokes it.** Today `tik-session` signs nothing
(its own header says so), and the worker signs as its account's own
actor, through the account's wrapper. Under this record:

1. Before `claude --bg`, `tik-session` runs
   `tik session open --label tik-<uuid> --ticket <uuid> --for 8h
   --writes <the process's worker patterns>` through the signer of its
   role account. The signer generates the composite session key into
   `${state}/<uuid>/session.key` (directory mode 0700, which `start`
   already sets for `${state}`, file mode 0600), signs the delegation
   with the long-lived key, and submits it to the tik server through
   the account's replica.
2. The wrapper the worker signs through finds the session key by the
   ticket its worktree names, and signs every event and connection
   assertion with it. It never reads the long-lived key.
3. `tik-session end` deletes the session key and signs a revocation. A
   session resumed after its window closed gets a new delegation on the
   next `start`.

**The worker cannot read the long-lived key.** Without that, a
compromised worker could mint delegations of its own and the window
would bound nothing. The long-lived key therefore belongs to a signer
the role account reaches only for `tik session open` and
`tik session revoke`, the way `tik-session` already reaches role
accounts through a sudo rule that runs one root-owned program and
nothing else (open choice 2).

The actor stays the account's actor (`claude-worker`,
`claude-verifier`, `claude-supervisor` in `tik-session`'s role table),
so role routing and the inbox need nothing new, and a session is told
apart in the record by its key and label. ADR 0038's stable slots
remain the identities; sessions are keys of a slot.

### 8. The composite form

**The session key is a composite `mldsa87-p384` key of ADR 0055 point 1,
generated in one piece as `tik key generate` does and never split. The
delegation is an event, signed with the delegator's composite key in the
context `tik-event`; a session-signed event carries `.csig.<fpr>` with
the session key's fingerprint, and a session-signed connection
assertion is an actor proof in `tik-actor-proof`.** No SSHSIG key is
ever delegated: the feature lands after ADR 0055's tickets 4 and 5, and
a store that still signs with SSHSIG has no session delegations. A
delegation carries the 2689-byte composite public key, about 3.6 KB in
base64, and one composite sidecar of 4635 to 4731 bytes, once per
session.

### Ranked alternatives

1. **Chosen: a `:session` attestation on the identity registry,
   credited to its delegator inside a window and a scope, with no
   chains.** It reuses the registry scan, the coverage filter of
   ADR 0055, the write-policy grammar and the composite key, and needs
   no network to judge an expired key.
2. **ADR 0037's `:delegation` with a longer window.** Its scope is the
   ticket heads a reviewer was shown, which a worker cannot know in
   advance, and its five-minute cap and touch rule are what make a
   batch review safe. Widening it would change what every existing
   delegation in a store means. Declined.
3. **A local rung-2 issuer binding ephemeral keys (ADR 0023).** The
   issuer's key would be as powerful as every actor key it can bind, its
   tokens are signed classically, and each session still costs a binding
   event. Declined, as ADR 0038 already weighed.
4. **One actor per session, registered in `actors` or the register.**
   Every session would be an authority's edit or need a dispatcher
   allowed to grant keys, routing would have to follow each new actor,
   and a ticket's history would scatter over throwaway names. Declined;
   ADR 0060 keeps key grants with the authorities.
5. **Rotating each actor's long-lived key daily.** It shortens a stolen
   key's life without any delegation, at the price of a trust-input
   change a day, which replicas accept by hand until ADR 0060, and a key
   that still outlives every session. Declined.
6. **OpenSSH certificates with a validity and principals.** They carry
   an expiry natively, but OpenSSH has no ML-DSA key type, and ADR 0055
   point 5 ends `actors` as an allowed-signers file. Declined.
7. **Online revocation (a status endpoint asked before crediting).**
   Every verifier would depend on a server's answer, which ADR 0013 and
   ADR 0038 rule out as a source of truth. Declined.

## Context

### What exists today

- ADR 0037's delegations are implemented in `tik.delegation` (shape and
  coverage, `max-window` of five minutes, `:fact/assert` only, heads
  scope) and `tik.delegation-trust` (a rung-1 signature through
  `actors`, the touch policy read from `oidc.edn`), on origin/main and
  with SSHSIG keys.
- The composite signature of ADR 0055 is on
  `feat/composite-event-signatures`: every write signs a `.csig.`
  sidecar, and connections prove their actor with the composite key.
  Origin/main still signs with SSHSIG and holds no `.csig.` sidecar.
- `tik-session` (metio/dotfiles, 2704fbc) starts one Claude Code
  background session per ticket, in a role account (`worker`,
  `verifier`, `supervisor`, capped at 6, 2 and 1) reached through sudo,
  keeps per-ticket state under `${state}/<uuid>` and syncs the account's
  replica before the session starts. It signs nothing; the session
  signs as its account's own actor (the script's header says so).

### Why sessions need their own keys

A worker session on the mini runs an agent unattended for hours on one
ticket. Today it signs with its account's long-lived key, so anything
that reads the session's environment or files can sign as that actor on
every ticket, without end, until somebody removes the key from `actors`
and every replica accepts the change. A delegated key confines the same
compromise to one ticket's scope and a few hours, and leaves the
long-lived key where the session cannot reach it.

## Resolved choices

These follow from accepted records and are not reopened here:

1. **No server key** (ADR 0038).
2. **One composite signature on every credited event** (ADR 0055).
3. **Revocation is prospective, and claimed time is claimed**
   (ADR 0010, ADR 0012).
4. **Stable worker slots are the actors** (ADR 0038 resolved
   question 1).

## Open choices

Each carries a recommendation for the maintainer.

1. **The window.** Recommended: twelve hours at most, eight by default
   for a worker session; a longer session is resumed with a new
   delegation. The length of today's worker sessions was not measured.
2. **Where the long-lived key lives on the mini.** Recommended: a
   signer account per role account, reached through a sudo rule that
   runs only `tik session open` and `tik session revoke`, so the
   session's account never holds the key file. The macOS keychain with
   an access-control list is the alternative, and was not checked.
3. **Renewal inside a running session.** Recommended: none; the wrapper
   refuses to sign with an expired key and tells the worker to stop, and
   the supervisor resumes it, which mints a new delegation.
4. **Interactive sessions.** ADR 0038 resolved question 4 keeps the
   plain `claude` identity for sessions the maintainer watches.
   Recommended: they open session keys too, through `tik-claude`, since
   the cost is one delegation per session and the gain is the same.

## Unverified

- Whether an environment variable set by `tik-session` reaches a
  `claude --bg` session, which Claude Code's supervisor holds; point 7
  avoids the question by having the wrapper find the key by ticket.
- The cost of a growing identity registry: a delegation per session on
  one registry ticket adds events every derivation that scans the
  registry reads; the fingerprint index bounds the lookup, the scan was
  not measured.
- Whether `tik.mcp-auth` on the composite branch can take a second
  source of keys without changing its cache; it was read, not changed.

## Consequences

- `tik session open`, `tik session revoke` and `tik session list` join
  the CLI; `tik.delegation` gains the `:session` claim beside
  `:delegation`.
- The coverage filter, admission, `tik explain`, `tik verify` and the
  bundle's `verify.sh` learn session delegations; the bundle carries
  them in `identity/` as it carries ADR 0037's.
- `tik-session` and the mini's wrappers change in metio/dotfiles, and
  the mini gains a signer per role account.
- A stolen session key signs for at most one session's scope and
  window, and nothing after expiry reaches a server.

## Tests an implementation needs

- A session-signed event inside window and scope counts; each of these
  counts for nothing: claimed before the window, after it, on a ticket
  outside the scope, of a type outside the writes, after a covered
  revocation, signed by a key no delegation names.
- A delegation signed by a rung-2 key, by another session key or by a
  key `actors` grants another actor covers nothing, and `tik verify`
  fails it.
- A delegation with a window of twelve hours and one second, with an
  empty ticket set, with `tik-witness` in its contexts, covers nothing.
- A session-signed `:session`, `:delegation`, `:passkey` or binding
  attestation, and a session-signed register edit, count for nothing
  even when the writes list them.
- A ticket minted by a session key may be written by the same key and
  not by another session's.
- Admission refuses a session-signed event after the window by the
  server's clock while its claimed instant lies inside, and after a
  stored revocation; a connection assertion by an expired session key
  is answered 401.
- The coverage filter's result is identical with and without the
  fingerprint index and the verdict cache (a property test over random
  delegations and events).
- `tik-session start` in a test account leaves a delegation in the
  store and a key the worker's wrapper uses; `end` removes the key and
  stores a revocation; the session's account cannot read the long-lived
  key (a shell test in metio/dotfiles).
