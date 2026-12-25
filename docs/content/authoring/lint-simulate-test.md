---
title: Lint, simulate, test
description: Proving a definition does what you meant — before a real ticket depends on it.
tags: [authoring, lint, testing, simulation]
---

Three checks, in the order you reach for them.

## Lint

```sh
tik lint processes/support-request.edn
```

The linter enforces what the kernel cannot:

- **The closed guard basis** — only operators the declared
  `:process/guard-vocab` admits.
- **Graph sanity** — every `:after` names a stage that exists, and no
  cycles.
- **Stratified negation** — a negated `[:stage-reached …]`, however deep
  inside `:and`, `:or` and `:not`, may only name a stage that has entered
  for good before the negating stage is judged: a strictly earlier
  stratum, counting the stages its own guards wait on. That is what makes
  the fixpoint provably deterministic.
- **Facts over flags** — a warning where a bare boolean stands in for
  information worth recording.
- **Prefix boundaries** — an `:artifact` prefix that does not end at a path
  boundary matches more than its author expects.
- **Roles waited on** — a warning where a stage's `:waits-on` role signs
  nothing anywhere in the definition. A role that signs only in a later
  stage passes, so this finds a role with nothing to do at all, not one
  with nothing to do yet; gated test cases find the latter.

Run in a store that has an `actors` file, it also judges who can act for
each role that a `:signed-by` or `:waits-on` names, with the members of
`roles.edn` taking the place of the definition's:

- a **warning** when the role is declared nowhere, has no members, or has
  none that `actors` registers, because no ticket can then get past it;
- an **info** line when only some members are not registered. Info lines
  still read `clean`;
- a **warning** when `roles.edn` is malformed, in place of the findings
  above.

Outside a store there is nobody to judge against, and these are left out.

With no argument it lints the *store* instead: open tickets missing
descriptions, titles, or signatures.

## Simulate

```sh
tik sim processes/support-request.edn
```

A scratch ticket against a definition that reloads on every save. Assert
facts, watch stages derive, and edit the definition in another window —
the fastest loop for finding out that a guard means something other than
what you read into it.

## Test

```sh
tik test processes/support-request.tests.edn
```

Scripted cases: evidence in, expected stages out. Deterministic — a fixed
epoch, pure derivation, no store — and a failing case prints `explain`, so
the process itself says why a stage did not derive. A file without cases,
or a case whose `:case/expect` asserts none of `:reached`, `:current`,
`:includes` or `:excludes`, is refused rather than passed, so a typo cannot
turn a gate green.

```clojure
{:test/process "support-request.edn"
 :test/cases
 [{:case/name "facts alone do not triage — the triager role must sign"
   :case/steps [[:actor "rando"]
                [:set [:category] :technical]
                [:set [:severity] :high]]
   :case/expect {:excludes #{:triaged}}}

  {:case/name "uncategorized tickets escalate after 48h"
   :case/steps [[:now "+PT49H"]]
   :case/expect {:includes #{:escalated}}}]}
```

`[:now "+PT49H"]` moves the evaluation clock, so time-gated stages are
testable without waiting and without a mock. `[:actor "rando"]` switches
who is signing, which is how a `:signed-by` guard gets tested from both
sides.

Write the negative cases. "A triager categorizing reaches `:triaged`" is
the easy half; "facts alone do not triage" is the half that catches a
`:signed-by` you dropped.

### Gated cases

A scripted step is applied whether or not its actor could have made that
write. In a store whose write policy gates an actor, and through
`tik agent`, only what the frontier offers is accepted. `:test/gated` names
the actors whose steps are judged that way, directly or by role:

```clojure
{:test/process "plan.edn"
 :test/roles {:architect {:members ["ada"]}}
 :test/gated {:roles [:architect]}
 :test/cases
 [{:case/name "only the architect may write the plan"
   :case/steps [[:actor "rando"]
                [:refused [:set [:plan] "mine"]]
                [:actor "ada"]
                [:set [:plan] "the plan"]]
   :case/expect {:includes #{:planned}}}]}
```

- A gated actor's `:set` and `:attest` must be offered by the frontier at
  that point. The case fails at the first one that is not, naming the
  step, the actor, the current stages and what the frontier offers.
- A gated actor's `:retract`, `:dispute` and `:attach` always fail,
  because the gated surface offers none of them.
- Actors the gate does not name, such as a probe or an open actor, write
  unjudged.
- `[:refused <step>]` asserts that the frontier does not admit the write to
  the current actor, gated or not. The write is never applied.
- `:case/gated` replaces the file's gate for one case, with a map of the
  same shape or `false`.

This is what finds a stage that asks a role for a fact no guard ahead of it
reads: ungated the case passes, and the real ticket is stuck. Each judged
step costs one full derivation over the events so far, so on a large
definition gate the roles that matter.

## Publish

```sh
tik process sign support-request
```

Signing archives the definition by content hash and signs those canonical
bytes. The hash stays the identity; the signature is the authority behind
it. In a store whose `actors` file registers an actor, no ticket can pin the definition
until it is signed, and each edit needs a new signature; see
[Published definitions](/cli/administration/#published-definitions).
