---
type: decision
status: accepted
date: 2026-12-04
title: every write that pins a process definition refuses one the store has not published, by default whenever the store registers actors, and definitions.edn states the rule explicitly
supersedes: null
---

# ADR 0054: a ticket pins only a published definition in a store that registers actors

## Decision

Proposed on 2026-12-04 under ticket c405da89 of the metio store and
accepted by the maintainer on 2026-12-13. Each
choice names the alternatives and why it was taken, ranked by security
first, then extensibility and re-use, then simplicity.

**A write that pins a process definition (a `:ticket/create` or a
`:process/migrate` event) is refused, before anything is stored, unless
the definition is published as the store requires. A store whose
`actors` file registers an actor requires a tik-process signature by a
registered actor (`tik process sign`) by default; `definitions.edn` in the store root
states the requirement explicitly as `{:pin :any}`, `{:pin :published}`
or `{:pin :published-by-another}`.**

1. **The check sits in the write path, beside the signature policy.**
   `append!*` refuses an event pinning a definition the store does not
   admit, as it already refuses one `signatures.edn` would reject. Every
   minting verb reaches the store through it: `tik new`, `tik_new` over
   MCP, `recur`, `rollout` (its parent under `track` and each child),
   `reprocess --apply`, and the mail, GitHub, GitLab, Redmine and Odoo
   bridges that open tickets. A check per verb was declined: the
   maintainer's rule is about what a store contains, and a verb added
   later would have to remember it. `rollout` also checks its child
   definition before it mints the parent, so a refusal leaves no
   childless parent; a re-run that mints no child checks nothing.
   Importing a bundle and `store migrate` copy existing history
   rather than mint, write below `append!*` and are unaffected.

   Amended on 2026-12-22 under ticket 2797ee69 of the metio store: a
   submit reaches the store without `append!*`, so step 5 of the
   admission gate judges the pin of every submitted create and migrate
   as well, before the write policy's class, so it binds open and
   pipeline actors too. It runs wherever step 5 runs: the server's
   submit, `tik submit`, `tik import --verify` and `tik admit`.
   Store-only judgments of stored history (a pull, a plain import,
   `tik verify`, the server's start and `tik quarantine`) never judge a
   pin, because a later `definitions.edn` would otherwise refuse
   tickets that were admissible when written.

2. **Without `definitions.edn`, the default follows the `actors` file.**
   A store whose `actors` file registers an actor (a line that is
   neither blank nor a comment) requires `:published`; any other store
   requires nothing. Publication is defined as a signature by an actor
   the `actors` file registers (`definition-publishers`), so in a store
   without one no definition can be published and a required
   publication could never be met. Requiring it everywhere would force
   every such store - each fresh `tik init` and every unsigned personal
   store - to write the opt-out, and an opt-out everybody writes
   protects nobody. The
   alternative of keying the default on whether any definition is
   already signed was declined: one signature, or one deleted sidecar,
   would silently switch the rule, whereas registering an actor is the
   deliberate act by which a store starts to rely on signatures.
   `tik actor add` prints a note when it registers the first actor of
   a store without `definitions.edn`.

3. **`definitions.edn` is the explicit, documented setting.** `:any`
   is the opt-out for a store that registers actors and does not sign
   definitions; `:published` restates the default; and
   `:published-by-another` requires a publisher other than the actor
   writing the event, the rule `tik_new` applies over MCP. The value is one keyword under one key so that a later
   requirement, such as a publisher in a named role, can be added as
   another value or a map without changing what existing files mean.
   A file that does not read as exactly this shape refuses every pin
   instead of falling back to the default: a store whose author asked
   for more must not quietly get less, as with `signatures.edn`
   (ADR 0036).

4. **A caller may raise the requirement for one write, never lower
   it.** `tik new --published-only` and every `tik_new` call over MCP
   raise it to `:published-by-another`, whatever `definitions.edn`
   says, so an agent working through the gated surface cannot mint
   under rules only it has signed, even in a store that opted out. No
   flag lowers the requirement; lowering it is a change to a file in
   the store, reviewed like any other.

5. **The rule judges the moment of pinning, never derivation.** `tik
   verify`, `rederive` and the evidence bundle do not read
   `definitions.edn`. Tickets that already pin an unpublished
   definition keep deriving as before, and signing that definition
   later publishes it for them too. Failing verification for such
   tickets was declined: the log never deletes, so a store holding one
   would fail its own audit for ever, and the three tickets that pinned
   an unsigned definition in the metio store are resolved by signing
   it or moving them with `reprocess`. A derived-cache key needs no
   change, since nothing derived reads the file.

## Context

The metio store forbids tickets pinning unsigned definitions: a
definition stays unsigned until the maintainer has reviewed and signed
it. On 2026-12-04 three tickets were minted against `change` v7 before
the maintainer signed it, because `tik new` checked nothing unless
called with `--published-only`, and agents mint through the
`tik-claude` wrapper, which runs `tik new` without it. The maintainer
decided that `tik new` must refuse such a mint.

## Consequences

- In a store whose `actors` file registers an actor, a definition must
  be signed before the first ticket pins it, and again after every
  edit, since signing covers one content hash. That includes the built-in `track`, which
  `rollout` uses for its parent.
- A store that registers actors and does not sign definitions writes
  `{:pin :any}` to `definitions.edn` once.
- Test fixtures that register actors and are about something other
  than publication declare `{:pin :any}` through
  `tik.harness/signs-no-definitions!`.
- Bridges that open tickets stop with the refusal when their configured
  process is unpublished, as they stop when a write breaks the signature
  policy.
- A refusal names the definition and its hash, and points at
  `tik process sign`; it does not mention the opt-out, so an agent that
  meets one is sent to the maintainer instead of to the policy file.

## Alternatives considered

- **Refuse in every store, with `tik init` writing `{:pin :any}`.** A
  store created before this change would have no file and refuse, which
  is the intent, but every store without actors could never satisfy the
  rule, and writing the opt-out on `init` makes the permissive setting
  the default for new stores anyway (decision 2).
- **Make `--published-only` the default.** It requires a publisher
  other than the minter, so a maintainer minting under a definition only
  they signed would be refused in their own store. It remains available
  per call and as `{:pin :published-by-another}`.
- **Check in each minting verb.** Declined for decision 1's reason.
