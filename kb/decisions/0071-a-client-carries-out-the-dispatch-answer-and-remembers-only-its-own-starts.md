---
type: decision
status: proposed
date: 2027-01-02
title: A client in the role's account carries out the server's dispatch answer through configured commands, and remembers only which starts it tried
supersedes: null
---

# ADR 0071: A client carries out the dispatch answer and remembers only its own starts

## Decision

`tik dispatch run` in `:mode :run` starts, wakes and ends the agent sessions
of a role by carrying out what `tik dispatch plan` answers (ADR 0069),
through commands the account configured.

- **Three parts stay apart.** The kernel derives. The server answers and
  starts nothing. A client in the account runs commands. No event, stage or
  guard knows of a session, and the client signs no event.
- **The client judges no ticket.** It holds no order, limit, selector or
  slot number. It asks again before every action, so each one follows from
  an answer that is seconds old.
- **It remembers its own starts.** A mark per ticket names the phase of the
  last start: starting, overdue, started, failed, asked or ended. One
  function decides every transition (`tik.dispatch-marks/step`). The mark is
  on disk before the command runs; a start whose outcome was not seen is
  settled from the session list.
- **A start is repeated only for a cause:** an event on the ticket, a new
  request, a stalled end, `tik dispatch retry`, a changed start command
  after a failure, or a start that never took place.
- **The client decides what counts as movement.** Every event does except
  the facts a start or an end causes itself, by default those below
  `[:session]`. It compares digests of the log, because every event moves
  the heads.
- **It fails closed.** Without a readable session list, or with an answer it
  cannot read, in another format or for another role, nothing starts, wakes
  or ends. Without the account's readings nothing starts.

## Context

ADR 0065 rejects a role that starts tickets in tik, and the plan keeps
`tik next` an inbox and tik no executor. Each account therefore needs a
program of its own that starts sessions. Two programs, one that orders and
one that starts, each keep a state, and the states come to disagree.

What those decisions protect stays true. Any registered actor can read the
same answer, and another program can take the client's place. Losing its
state can repeat a start and can never change a stage.

The lock and the marks guard processes on one machine and never the log, so
ADR 0021 is untouched. Two accounts of one role do not see each other's
sessions, a limit ADR 0069 names.

## Consequences

- The CLI gains a verb that starts work. Sections 12 and 17 of the plan say
  where the line runs.
- A session that is lost in the middle of its work is not started again
  until its ticket moves, a request names it, or somebody runs
  `tik dispatch retry`.
- An event that arrives while a session waits for an answer its ticket does
  not record counts as known to that session.
- A session that starts and ends between two looks of a dispatcher that died
  leaves no trace, and its start is repeated once.
- A look costs the server one derived answer per action and one per round in
  which a mark holds a ticket back.

## Rejected alternatives

- **The server starts the sessions.** It would need a way into every
  account.
- **Marks as events.** They would move the heads they are compared with, and
  no guard reads them.
- **The paths bridges record as no movement.** A pull request that conflicts
  a second time would never wake its resolver.
- **A library call in place of the child process.** In direct mode an
  unreachable server ends the process that asks it.
