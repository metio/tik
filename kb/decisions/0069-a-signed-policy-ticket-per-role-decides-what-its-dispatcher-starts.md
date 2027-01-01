---
type: decision
status: proposed
date: 2027-01-01
title: A signed policy ticket per role decides what its dispatcher starts, the answer is derived on request from the board, the policy and the caller's readings, and a damaged policy starts nothing
supersedes: null
---

# ADR 0069: A signed policy ticket per role decides what its dispatcher starts

## Decision

`tik dispatch plan --role r` answers which sessions of a role go on or end
and which tickets start. The answer is a pure function of the board, the
role's signed policy, the caller's readings and the time
(`tik.dispatch-plan`, `tik.dispatch-policy`). It lives in the porcelain,
starts nothing and is stored nowhere.

- **The policy is facts of tickets** that pin the definition
  `dispatch-policy`: one for every role and one per role with values of its
  own. Each holds a standing record, an override with a mandatory expiry
  and a list of requests, every one a single fact, so a reader never sees
  half a change.
- **The steering role** is the one the store's named definition lets sign
  the standing record. A definition a ticket pins cannot name another.
- **Four layers decide field by field:** standing of every role, standing
  of the role, override of every role, override of the role. The answer
  names the layer and the signer of each value.
- **It fails closed.** A record that is foreign, disputed, retracted,
  contested or unreadable, and a second ticket for one role, take the
  policy out of force. Nothing starts or wakes then, and no session ends
  for that reason. The policy for every role is required, because it
  carries the limit and says whose turn a ticket is. It also lists the
  roles that have a policy of their own, so a lost one is noticed and
  never replaced by wider common values.
- **Contention resolves by derivation.** Two concurrent writes are a
  conflict, and a member's next write settles it. There is no lock (ADR
  0021).
- **Policy tickets are settled while in force**, so they stand in no inbox.
  The unreached stage `:retired` keeps their facts on the steering role's
  frontier, which lets a gated member write them again.
- **The caller counts.** Sessions, slots, open pull requests and tickets it
  cannot start are arguments, and a server takes them from a member of the
  role only. It keeps the last ones in memory for readers without readings;
  no answer to a dispatcher uses them, so every replica answers the same.
- **`plan`, `why` and `policy` ask the store.** Every other subcommand of
  `tik dispatch` works with one account's sessions and stays local.

## Context

The slots, the limit and the order of each dispatcher stood in files of the
machine that runs it. Changing them for an afternoon took a commit there
and a rollout. ADR 0065 gave a caller an order on request and left open who
supplies it; ADR 0066 watches sessions and starts none.

PLAN section 12 keeps `tik next` an inbox. This answer has a verb and
routes of its own for that reason, and the kernel still says nothing about
what should happen next.

## Alternatives

- **A file of the store.** No route changes one, a change would not be
  attributable to an actor, and two writers would overwrite each other.
- **The ticket id derived from the role**, as ADR 0039 does for the
  register. Whoever mints first would occupy it. Counting only what the
  steering role signed needs no reserved id.
- **Skipping a damaged layer.** It may have been the restriction, so any
  registered actor could widen what a role starts by writing over it.
- **The server remembering sessions.** Replicas would answer differently,
  and a restart would change what starts.

## Consequences

- One write on the policy ticket for every role, by any actor a store does
  not gate, stops every role until a member repairs it. It can widen
  nothing.
- A role missing from `:own-policies` falls back to the common values when
  its ticket is lost. An answer warns only while the unclaimed ticket
  still names the role.
- Slots count per account. Two accounts of one role do not see each
  other's sessions.
