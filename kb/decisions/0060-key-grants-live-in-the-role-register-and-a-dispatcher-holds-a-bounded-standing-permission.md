---
type: decision
status: proposed
date: 2026-12-15
title: Key grants move from the actors file into the signed role register, so replicas follow them from the pinned root, and a dispatcher holds a standing permission, bounded and signed by the authorities, to place agent actors in agent roles
supersedes: null
---

# ADR 0060: Key grants live in the role register, and a dispatcher holds a bounded standing permission

## Decision

Proposed on 2026-12-15 under ticket 8a1ab226 of the metio store. Not
accepted and not implemented. It decides the two items ADR 0039 left to
their own record: moving rung-1 key grants from `actors` into the
register's signed log (its "Consequences" and resolved question 7), and
the standing shape of a dispatcher's power over agent roles (its
point 9 and ADR 0038 resolved question 6). It was written against tik
origin/main 5c037a9a, the register branch stack of ticket 75ae4dbe-ce1e-4646-9ed0-69637395b53b
(`feat/role-register-bundles`, 9c9b1836, not merged) and the composite
branch `feat/composite-event-signatures` (32dcab74, not merged). Each
choice names the alternatives, ranked by security first, then
extensibility and re-use, then performance; what this record could not
check is listed under "Unverified".

**Which composite key may sign for which actor, and in which contexts,
becomes a fact on the register ticket, asserted by register authorities
like role membership. A key counts for an event when a grant was in
force at the event's claimed instant, so rotating a key keeps the
history it signed. Once the register holds a grant, `actors` is no
longer read, and a replica that pinned the register's root follows every
grant as an event it verifies, with no `tik remote trust --accept`. A
dispatcher gets a standing permission the authorities sign: which agent
roles it may fill, how many members each may hold, and until when. It
places actors that already hold a grant and that the register does not
declare human into those roles, on a path of their own that adds to a
role's members and never replaces them, and its placements lapse with
the permission.**

### 1. Key grants are register facts

**The fact `[:grant <actor> :keys]` holds a sorted vector of entries
`{:key "mldsa87-p384 <base64 composite public key>" :contexts #{…}}`,
one per key the actor may sign with.** One assertion replaces the
actor's keys wholly, as `[:role … :members]` replaces a role's members
(ADR 0039 point 1).

- `:contexts` names ADR 0055 contexts exactly, from its closed set, as
  ADR 0055 point 5 and the `actors` grammar of `tik.composite-key` on
  origin/main already require: no patterns, no default, a misspelt
  context refused.
- A key named for more than one actor grants nothing to any of them,
  which is the rule `tik.composite-key` applies to `actors` lines, so a
  grant can neither move a key between actors nor widen another's.
- An edit counts when the register's rules credit it (ADR 0039 point 2):
  a signature by an authority in force among the edit's ancestors, under
  the composite of ADR 0055 as ADR 0039 point 8 says. The threshold of
  `[:register :authorities]` does not apply to grants, as it does not
  apply to membership.
- The genesis may carry grants. `tik register init` imports every
  composite line of `actors` as one grant edit per actor, signed by the
  authority that runs it; classical lines are not imported, since
  ADR 0055 removes them in the store's migration.
- `tik actor add` in a store whose register holds grants writes a signed
  grant edit and refuses without an authority key, as `tik roles add`
  does under ADR 0039.

### 2. A grant counts at the event's claimed instant

**A key counts for an event when a grant of that key, to the event's
actor, with the context of the signature, was in force at the event's
claimed `:event/at`: from the claimed instant of the credited edit that
granted it until the claimed instant of the credited edit that removed
it.** Removal is prospective, which is what ADR 0010 requires of
revocation, so rotating a key keeps the events it signed. A key that was
compromised is answered as ADR 0010 answers it: by disputing the facts
it asserted, and with a witness countersignature over heads, which
closes the window in which a thief can backdate events into the grant's
lifetime.

This differs from role membership, which ADR 0039 point 3 resolves at
the derivation instant and keeps present-tense for in-flight tickets. A
grant decides whether an event was authored by its actor, and that
answer must not change when the key is later retired; membership
decides authorization, whose time-aware form ADR 0039 leaves deferred,
and this record does not change that.

The fold of the register turns each key's grants into a sorted list of
intervals once per register head, so judging an event costs a binary
search beside the composite check. Admission (ADR 0050 part 3) and
connection assertions (ADR 0038 point 4) use the grants in force at the
server's own time, so a removed key opens no connection and submits
nothing from the moment the server holds its removal.

### 3. `actors` stops being read

**Once the register holds one credited grant edit, every rung-1 key
comes from the register: for events, delegations (ADR 0037, ADR 0059),
definition publications (ADR 0015), witness marks and anchors
(ADR 0055 point 9), skill manifests and connection proofs.** An `actors`
file beside such a register is ignored, and `tik verify` notes it, as it
notes a `roles.edn` beside a register (ADR 0039 point 7). ADR 0054's
default, which follows whether `actors` registers an actor, follows
whether the register grants a key, in such a store.

Authorities' own keys stay in `[:register :authorities]` and are
checked against the register alone (ADR 0039 point 2). An authority
signs ordinary events only with a key granted under its actor, so the
power to edit the register and the power to sign as an actor stay two
entries, and losing one does not lose the other.

### 4. Replicas follow grants without accepting trust changes

**A replica pins the register's root fingerprints (ADR 0039 resolved
question 1, ADR 0050 part 4). In a store whose register holds grants,
`actors` and `roles.edn` leave the trust inputs a replica pins, so a
grant edit reaches a replica as an event it verifies against the
pinned root, and `tik remote trust --accept` is asked only when a pinned
input that remains changes.** Today the trust inputs are `actors`,
`pq-signers`, `signatures.edn`, `oidc.edn`, `roles.edn` and
`definitions.edn` (`tik.store.protocol`), and a pull whose digests
differ from the pins stops with "check the change, then: tik remote
trust --accept" (`trust-changed`, `cli/tik/remote.clj`).

A server that serves a forged `actors` line to such a replica changes
nothing the replica derives, and a forged grant edit is not credited
because no pinned authority signed it. That is the exit of ADR 0050
phase 2, and ADR 0057 part 3 requires it before a hosted tenant is
served: a tenant's genesis carries its grants, and the service holds no
file that decides a tenant's keys.

### 5. The dispatcher's standing permission

**The fact `[:register :dispatchers]` maps a dispatcher actor to its
permission:**

```clojure
{"claude" {:roles       #{:worker :verifier}
           :max-members {:worker 8 :verifier 3}
           :not-after   #inst "2027-03-15T00:00:00Z"}}
```

- **Who signs it.** An edit of `[:register :dispatchers]` counts only
  with the signatures the threshold of `[:register :authorities]`
  requires, because it widens who may edit the register, as a change of
  the authorities does. A removal revokes causally, as ADR 0039 point 2
  says for authority keys: a dispatcher edit counts only when it is an
  ancestor of every credited edit that removes or narrows the
  permission it relied on.
- **What it may edit.** Only `[:role <role> :dispatched]`, a sorted
  vector of actor names, for a role its permission lists. It never edits
  `:members`, `:humans`, `:authorities`, grants or dispatchers.
- **When an edit counts.** All of these hold, or the whole edit counts
  for nothing:
  1. it is signed by a key granted to the dispatcher actor directly;
     a session key (ADR 0059), a delegated key and a rung-2 key cannot
     sign a dispatcher edit;
  2. the permission is credited among the edit's ancestors, and the
     edit's claimed instant precedes `:not-after`;
  3. the role's store kind is `:agents` (ADR 0039 point 5, the strictest
     kind any definition in the store declares);
  4. every actor it names holds a grant in force, is not declared human
     by the register, and is not the dispatcher itself;
  5. it names at most `:max-members` of that role actors.
- **How a role resolves.** A role's members are what they are today,
  the register's `:members` when an authority named the role and the
  pinned definition's members otherwise, together with the dispatched
  actors whose edit counts and whose permission is in force at the
  derivation instant. A permission that expires or is removed takes its
  placements with it. A role whose store kind becomes `:anyone` or
  `:humans` through a later definition drops its dispatched members.
  Concurrent dispatched values resolve to their intersection, as
  ADR 0039 point 3 resolves membership.

**The current behaviour this keeps away from dispatching.** A role that
`roles.edn` names replaces the members a process definition declares for
it, wholly (`resolve-roles`, `src/tik/process.cljc`), and the register
on the branch stack keeps that rule (`effective-roles`,
`src/tik/register.clj` on `feat/role-register-bundles`). Had a
dispatcher edited `:members`, its first placement would have silently
removed every member the definition declares. The `:dispatched` path
adds and never replaces, so a dispatcher cannot remove anyone the
authorities or a definition put in a role; an authority's `:members`
edit keeps the whole-role override, because a departure has to be
expressible.

### Ranked alternatives for the grants

1. **Chosen: grants as register facts, credited at the event's claimed
   instant.**
2. **A detached signature over `actors`.** A writer can restore an older
   file with its valid signature, and the file has no history; ADR 0039
   declined the same shape for `roles.edn`. Declined.
3. **Grants as attestations on identity-registry tickets.** Any ticket
   pinned to that process is a registry (ADR 0023), and two grants on
   two tickets are always concurrent, so removal could not be causal.
   Declined, as ADR 0039 declined it for membership.
4. **`actors` kept, pinned by digest.** It is today's behaviour: every
   key change stops every replica until a person accepts it, and the
   server's file stays the trust base between pins. Declined; it fails
   ADR 0050 phase 2's exit.
5. **Grants resolved at the derivation instant, like membership.**
   Retiring a key would take away the history it signed, against
   ADR 0010. Declined.

### Ranked alternatives for the dispatcher

1. **Chosen: a permission in the register, placements on an additive
   path that lapse with it.**
2. **A standing ADR 0037-shaped delegation to the dispatcher**, as
   ADR 0039 point 9 sketched. It would live on an identity-registry
   ticket, outside the register's causal order, so removing it could not
   revoke causally, and ADR 0037's shape (five minutes, heads scope)
   would need a second shape anyway. Declined.
3. **Dispatcher edits of `:members`, checked as a change against the
   previous value.** The first edit of a role would drop the members the
   definition declares, and a verifier would have to reason about
   deltas between concurrent values. Declined.
4. **A dispatcher that also grants keys under a name prefix.** It would
   create actors as well as place them, which gives a compromised
   dispatcher a supply of fresh identities in every role it fills.
   ADR 0059's session keys give each session its own key without new
   actors, so the power is not needed. Declined; open choice 3 keeps
   the question.
5. **No dispatcher: every placement signed by an authority.** It is
   today's rule and costs the maintainer a touch per move (ADR 0039
   resolved question 4). Declined as the only path; it remains the path
   for every role the permission does not list.

## Context

### What exists today

- `actors` is a trust input beside the events, unsigned, read by every
  verifier and pinned by a replica's digest (`tik.store.protocol`,
  `cli/tik/remote.clj`).
- On origin/main, `resolve-roles` overrides a definition's roles from
  `roles.edn` role by role and wholly. The metio store holds
  `{:worker {:members ["claude-mini" "mac-mini-claude-worker"]}}` in
  `roles.edn`, read on the Mac mini on 2026-12-13 (ADR 0039 on its
  branch, "Context"); this record did not re-read the store.
- The register of ADR 0039 is on the branch stack of ticket 75ae4dbe-ce1e-4646-9ed0-69637395b53b,
  not merged. Its reader governs `[:register :authorities]`,
  `[:register :humans]` and `[:role … :members]` (`register-path?`,
  `src/tik/register.clj`), checks authority keys against the register
  alone, and keeps role kinds per definition.
- `tik.composite-key` on origin/main parses composite keys in `actors`
  with exact contexts and grants nothing to a key named on two lines.

### What the two items need from each other

A dispatcher placing actors in roles is only as safe as the set of
actors it may name. With grants in the register, "an actor holding a
grant in force" is something every replica derives from signed events,
so the dispatcher's limits are checked against the same log they live
in.

## Resolved choices

These follow from accepted records and are not reopened here:

1. **The register is a signed log with authorities rooted in its
   genesis** (ADR 0039).
2. **`actors` moves into the signed log after metio phase 1 and before
   the hosted phase 3** (ADR 0039 resolved question 7).
3. **Undeclared roles count as `:humans` for register edits**
   (ADR 0039 resolved question 6), so a dispatcher can fill only roles a
   definition declares `:agents`.
4. **One composite signature on every credited event** (ADR 0055).

## Open choices

Each carries a recommendation for the maintainer.

1. **The longest permission.** Recommended: `:not-after` at most 90 days
   after the edit's claimed instant, so a forgotten permission lapses.
2. **`:anyone` roles.** Recommended: excluded, as point 5 says; a role
   that may hold people stays an authority's to fill.
3. **Dispatchers that grant keys.** Recommended: no, as alternative 4
   says, unless a process needs per-session actors that ADR 0059 cannot
   serve.
4. **Other trust inputs.** `oidc.edn`, `jwks/` and `definitions.edn`
   stay pinned by digest. Recommended: move the binding policy and the
   pinned issuer keys into the register in a later record, so a replica
   asks for acceptance only when its root changes.

## Unverified

- Which metio definitions declare members for `:worker`, and so which
  members `roles.edn` already overrides; the store was not read for
  this record.
- The cost of the per-key interval index on a register with many
  grants; no register of that size exists.
- Whether ADR 0054's write-path check on the register branch reads
  `actors` in one place that a register-backed source can replace; it
  was not traced.

## Consequences

- The register reader gains `[:grant … :keys]`, `[:register
  :dispatchers]` and `[:role … :dispatched]`, each with its own
  crediting rule.
- Every verifier of a register-backed store reads keys from the register;
  `actors` survives for stores without a register.
- Replicas stop asking for acceptance on key changes; `remote.edn`'s
  pins shrink to the register root and the inputs point 4 leaves.
- The supervisor on prox15 can move agent actors between agent roles
  without the maintainer's touch, inside limits the maintainer signed
  and only until they lapse.

The work lands after ADR 0039's steps 1 to 7 and ADR 0055's tickets 3
and 4, in small pull requests:

1. Grants in the pure register reader, with intervals.
2. The CLI reads keys from the register; `tik register init` imports
   `actors`; `tik actor add` writes grant edits.
3. Admission, connection assertions, `tik verify` and the bundle's
   `verify.sh` follow.
4. Replica pins drop `actors` and `roles.edn` in register-backed stores.
5. Dispatcher permissions and the `:dispatched` path, with
   `tik register dispatch` for the authority and `tik roles dispatch`
   for the dispatcher.
6. In the metio store, through tickets: grants imported, `actors`
   retired, the supervisor's permission signed by the maintainer.

## Tests an implementation needs

- A grant edit by an authority counts; one by a non-authority, by a
  removed authority on a fork, and one naming a context outside the
  closed set count for nothing.
- A key granted to two actors signs for neither.
- An event claimed while its key was granted counts after the key is
  removed; one claimed after the removal does not; `--at` before the
  grant does not credit it.
- With a register holding grants, a key added only to `actors` signs
  nothing, and `tik verify` notes the ignored file.
- A replica pinned to the register root pulls a grant edit without
  `--accept`; a forged `actors` line served by the server changes no
  derived stage on the replica; a forged grant edit is not credited.
- A dispatcher edit counts inside its permission; each of these makes
  it count for nothing: a role outside the permission, a role of kind
  `:anyone` or `:humans`, a human actor, an actor without a grant, the
  dispatcher itself, one member over the limit, a claimed instant after
  `:not-after`, a signature by a session or rung-2 key, a fork that did
  not see a narrowing of the permission.
- A dispatcher's placement adds to a role whose members the definition
  declares and to one whose members an authority set, and removes
  neither.
- Placements vanish when the permission expires or is removed, and
  when a definition re-declares the role `:anyone`.
- A permission edit below the authorities' threshold counts for
  nothing.
