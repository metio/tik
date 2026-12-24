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
- **Frozen facts** — a warning for a fact that nobody signing through the
  gated frontier can correct once the stages reading it are reached,
  because no stage that asks for its signature can reopen. Read the
  signature beside a value that a later round changes, such as a verdict,
  or mark a fact that is written once in its schema:
  `[:string {:min 20 :lint/write-once true}]`. The marker silences the
  warning and changes nothing about who may write.
  `{:lint {:frozen-facts :off}}` turns the check off for a definition. An
  open actor, and a pipeline actor whose `:writes` match, can still
  correct such a fact.
- **Prefix boundaries** — an `:artifact` prefix that does not end at a path
  boundary matches more than its author expects.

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

## Publish

```sh
tik process sign support-request
```

Signing archives the definition by content hash and signs those canonical
bytes. The hash stays the identity; the signature is the authority behind
it. In a store whose `actors` file registers an actor, no ticket can pin the definition
until it is signed, and each edit needs a new signature; see
[Published definitions](/cli/administration/#published-definitions).
