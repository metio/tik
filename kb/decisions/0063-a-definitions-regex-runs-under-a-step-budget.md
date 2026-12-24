---
type: decision
status: proposed
date: 2026-12-22
title: The :re matches of one schema check share a fixed budget of 1,000,000 character reads, a check past it derives :schema/unsupported, and the rederive service refuses a derivation past 30 seconds
supersedes: null
---

# ADR 0063: A definition's regex runs under a step budget

## Decision

Every `:re` schema in a process definition (a `:process/facts` entry, a
`:malli` guard, a template's `:tik/params`) compiles under
`tik.process/schema-registry` to a predicate that runs `re-find` over a
`CharSequence` counting its character reads. Past 1,000,000 reads in one
schema check it throws, the throw reaches the `catch` of `schema-holds?`, and the
guard reports `:schema/unsupported`, as it does for a schema that names
`:fn`. The registry also drops malli's `java.util.regex.Pattern` key, so
malli's own unbounded `:re` cannot be reached.

All `:re` nodes of one check, over every string of the value, draw on one
counter, which `schema-holds?` and `schema-errors` each create and hand
to malli in the compile options. It is never shared across checks, so a
schema's answer stays a function of the schema and the value, and a guard
stays a pure function of `(state, now, reached)`. A template's params,
compiled outside those two functions, keep a budget per match.

Guards keep a schema's answer in the evaluation-local memo that already
holds fact statuses, so one fixpoint checks each declared fact path and
each distinct `:malli` schema once.

A read on an interrupted thread throws `:tik.process/cancelled`, which no
check turns into an answer: derivation returns what its inputs determine
or does not return. `tik-server rederive` uses this to run each
derivation under a deadline of 30 seconds. Past it, every request waiting
on the derivation is refused with status 400, and nothing is cached. The
clock is the service's; the kernel reads none.

## Context

A definition travels: it is pinned by hash, shipped in evidence bundles
and re-derived by whoever holds one, including `tik rederive --serve`.
malli's `:re` runs `java.util.regex`, which backtracks, so a stranger's
bundle with `[:re "^(.*a){12}$"]` and a fact of forty `a`s and a `!` held
derivation for hours, and the service never answered. The kernel already
refused `:fn` and `:multi` on the same ground: a definition is material a
stranger produced.

## Rejected alternatives

- **RE2/J or another linear-time engine.** It is not available under
  babashka, and it changes the meaning of pinned patterns that use
  backreferences or lookaround, which a pinned definition may not have
  changed under it.
- **Dropping `:re` from the registry.** About forty distinct patterns in
  pinned store definitions use it; their tickets would stop deriving.
- **Allowing `:re` only from trusted provenance.** Derivation would then
  depend on where a definition came from, not on its content, which
  breaks derived beats declared.
- **A budget per match.** A list of strings that each stay just under it
  costs one budget per string: twenty strings of eighteen characters held
  a check for 12.6 s under babashka, and a megabyte of them would hold it
  for hours.
- **A budget per derivation.** A guard's answer would depend on what
  earlier guards had spent, so stage order would decide it.
- **A wall-clock deadline in the kernel.** It is an implicit clock in the kernel, and
  two replicas on machines of different speed would derive different
  stages from the same events (ADR 0021).
- **malli's own `:re` with a counting input.** Its validator and explainer
  catch every exception, so an exhausted budget would read as a mismatch
  (`false`) rather than as a schema that may not be evaluated.

## Consequences

- Anchored, linear patterns reach the bound only on a value of about a
  megabyte, all its strings together. An exhausted check costs about 70-90 ms on the JVM and about
  1-1.5 s under babashka on the Mac mini.
- The count belongs to the regex engine. A JDK whose `java.util.regex`
  reads a different number of characters can flip a value within a few
  percent of the bound between a match answer and `:schema/unsupported`;
  only pathological pattern and value pairs come near it.
- Backtracking that reads no character escapes the count. Java's loop
  nodes cut zero-width repetition, and 23 probes of empty-alternative
  loops each finished at once, but that is an observation, not a proof.
- The kernel bounds one check. A large definition over many events still
  costs up to two budgets per check and event, so `tik rederive` on the
  command line takes as long as the bundle's size makes it, and the
  service refuses past its deadline.
- `tik lint` is unchanged: whether a pattern backtracks depends on the
  value, so lint cannot detect it soundly.
- One composite pattern answers for all of its nodes: `[:or [:re evil]
  :string]` derives `:schema/unsupported` once the `:re` exhausts its
  budget, even though `:string` would hold.
