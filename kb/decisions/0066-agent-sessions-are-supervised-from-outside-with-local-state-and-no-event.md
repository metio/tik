---
type: decision
status: proposed
date: 2026-12-29
title: tik dispatch supervises the agent sessions of a role from outside, through configured commands, with local state and without an event
supersedes: null
---

# ADR 0066: Agent sessions are supervised from outside, with local state and no event

## Decision

`tik dispatch run` is a long-running verb of the tik CLI in the account that
holds a role's agent sessions. It judges every session on each look, ends a
stalled one when its configuration says so, and shows them all through
`tik dispatch status`. It starts and wakes no session.

- **Sessions are known through commands.** One configured command lists
  them, one ends one, an optional one names the processes that wait in a
  build queue. tik knows nothing about the program that runs the sessions,
  and a restarted dispatcher finds them all again.
- **A session is stalled when nothing spares it:** it is working and busy,
  wrote no output and signed no event for the quiet time, and none of its
  tool calls waits in the queue or uses CPU. A tool call is measured by the
  CPU time of its process tree over the hang time, since a dead one can
  still poll. The CPU of the session itself decides nothing.
- **What was not read ends nothing.** A missing key, a failing command or an
  unread log leaves the sessions it concerns alone, and the status names it.
- **Sessions that fell silent together are held back** until each was silent
  for the hang time, and their ends do not count, because a usage limit or
  an outage looks like this.
- **A ticket is given up** after a number of stalled ends without an event
  of the account's own actor. The mark goes when an event deals with the
  ticket: a migration, or a fact outside the paths bridges and probes
  record. The event decides and not its signer, since one actor can hold a
  bridge's role and answer a need.
- **No event is signed.** A stall is a fact about a process on one machine,
  and no guard reads it. Count, mark and last look are files of the account.
- **Report-only is the default.** Ending is switched on per role.

The rule is `tik.dispatch`, pure functions of the readings and the time;
`tik.dispatcher` runs the commands.

## Context

An agent session can stay "working" for days after it stopped doing
anything. It holds one of the few slots of its role, and nothing in its
ticket shows it: the log only lacks events.

The state is about processes and holds nothing the log derives. The
operating system lock that admits one dispatcher per state directory guards
the ending of processes on one machine, never the log, so ADR 0021 is
untouched.

## Consequences

- A session that prints now and then without getting anywhere is not
  stalled by this rule.
- A tool call that only waits for something remote for longer than the hang
  time counts as hanging.
- A given-up ticket shows in the status of that account and not in
  `tik explain`.
- After a restart, a tool call is watched for a full hang time before it can
  count as hanging, since the CPU readings live in memory.

## Rejected alternatives

- **A pipeline of the server** (ADR 0050). The server holds no session and
  may not signal the processes of another account.
- **An event per stall.** It would move the ticket's heads, which others read
  as progress.
- **Absence of child processes as the sign of a dead session.** Sessions keep
  helper processes that belong to no tool call.
- **Holding a silent group for ever.** After an outage whose sessions do not
  recover, the role would keep no slot.
