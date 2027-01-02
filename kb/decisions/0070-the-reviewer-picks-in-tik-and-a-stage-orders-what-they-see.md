---
type: decision
status: accepted
date: 2027-01-02
title: The reviewer picks what to sign in tik, and a stage may order what they see
supersedes: null
---

# ADR 0070: The reviewer picks in tik, and a stage may order what they see

## Decision

Accepted by the approval of the plan this decision was built from.

**`tik review --pick` shows every waiting item, signs the marked ones and
needs no other program. What it shows is derived; a stage may order it
with `:review` and can hide nothing.**

1. **The view is derived.** It holds what the signature sets, the other
   stages that wait on the reviewer, the facts the guards on the way to
   the stage read, and every other fact, each with its author. A
   definition is shown whole, after its difference from the last
   published one with the same `:process/id`.
2. **`:review` is presentation data.** `{:facts [path …] :text [path …]}`
   stands on the stage a signature reaches. `tik lint` checks its shape
   and paths. The kernel does not read it, no guard depends on it, and of a
   malformed one only the valid paths count; without a valid path under
   `:facts` the derived order stands. A fact it does not name still
   appears, so an author cannot hide the one that would change the
   reviewer's mind.
3. **A yes covers what was on the screen.** It counts once every line of
   every signed value was shown, in the opened item or in the
   confirmation. Keys typed earlier are dropped.
4. **Three checks cover three windows.** A pin chooses what a run lists.
   After the yes the marked items are planned again and compared with the
   listed rows. In direct mode the server names the heads of the written
   tickets once more right before the submit. A difference in any marked
   item signs none of them, because the reviewer answered for the batch.
5. **Foreign text is inert.** Control, bidirectional and zero-width
   characters are written as escapes wherever a title, a value or a
   definition is printed.

## Consequences

- `:review` is part of the definition's hash. Adding it makes a version
  that has to be published, and a ticket keeps the order of the version
  it pins. The derived view therefore has to be enough by itself.
- The third check narrows the window before the submit and does not close
  it. A ticket that moves after it gets the signature beside the other
  write; each event names its own parents, and derivation handles siblings
  (ADR 0021). No lock is taken.
- A fact that points elsewhere, such as a notebook entry, is shown as its
  reference. tik fetches nothing for it and holds no credential for it.
- The terminal is driven through `stty` and escape sequences, without a
  library. Where that does not work the same state is asked for by item
  numbers on standard input.
