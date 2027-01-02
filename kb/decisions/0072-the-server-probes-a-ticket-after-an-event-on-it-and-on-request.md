---
type: decision
status: accepted
date: 2027-01-02
title: The server probes a ticket after an event on it and on request, from one queue per store, as the delegate of a pipeline
supersedes: null
---

# ADR 0072: The server probes a ticket after an event on it and on request

## Decision

Accepted by the maintainer's approval of the plan this decision was built
from. It adds a third kind of pipeline to ADR 0042, shares the events
digest of ADR 0045, and amends point 2 of ADR 0038 and section 2 of
ADR 0062.

**A pipeline of a multi-store backend may say `:on-change true`. The
backend then probes each ticket its selector picks soon after the ticket
gained an event, and when a registered actor asks. Every run is a child
process `tik probe <id>` that signs as the pipeline's `:as`.**

1. **The trigger.** Every two seconds the backend compares the store's
   listing tokens with those of the pass before. A ticket that changed is
   probed once it was quiet for `:quiet` (ten seconds unless the pipeline
   says otherwise), and at the latest a minute after its first change. The
   first `:on-change` pipeline in configuration order whose selector picks
   the ticket runs it. A settled ticket, and one whose process declares no
   probe, is left alone.
2. **The record.** After a probe that ran, tik keeps a digest of the event
   ids the probe read and of those it appended, one file per ticket, actor
   and reclaim role under `$XDG_STATE_HOME/tik/probed/`. A ticket is due
   when the digest of its log differs. The probe's own facts therefore
   never make it due, and an event stored while it ran does. The pull
   request source of `bridge github`, the timed sweeps and the queue keep
   the same record, so none repeats what another just probed. A record is
   an operational cursor and no evidence (ADR 0013): losing one costs a
   probe. The first start of a pipeline records every ticket it picks
   without probing it.
3. **The queue.** One queue per store runs one probe at a time. Tickets
   somebody asked for go before those that changed. A probe that failed,
   timed out or found its clone taken is tried again after one minute,
   doubling to ten; a blocked one waits for the next event, request or
   timed sweep. Two runs of one ticket are at least ten seconds apart. The
   queue lives in memory and is a pure function of its state and the clock
   (`tik.probe-queue`).
4. **One probe per clone.** A probe that runs in a repository directory
   holds a lock on it, because probe scripts fetch into the clone and read
   `FETCH_HEAD`. The lock excludes other processes of the host, so it also
   holds between the queue and the timed pipelines. After 60 seconds of
   waiting the ticket counts as blocked. The lock guards a working tree on
   one host. No event, derivation or union of logs depends on it, so
   ADR 0021 is untouched.
5. **The instant.** A run claims the start of the one-minute slot it
   starts in, for a triggered and a requested probe alike, so two replicas
   that read the same world in one slot write the same event. The instant
   of the triggering event is not used, because its author chose it. Two
   replicas in different slots may each write one equal fact.
6. **The request.** `POST v1/probe/<id>` queues a probe and answers at
   once; `GET v1/probe/<id>?request=` tells how it ended. The handler runs
   and signs nothing. The request carries a ticket id and no body, so
   nobody can pass a command, a selector or an actor. A request that
   arrives during a run causes one more, since the running one may have
   read the world before it. Any registered actor may ask for the tickets a
   selector picks, settled or not. An actor waits for at most
   `:probe/waiting` tickets (20), under the limits of ADR 0056.
7. **The answer.** It names the outcome, the facts and the stages gained.
   Of a probe that did not run it says why in fixed words. The output of
   the script and the paths of the host stay in the server's log.
   A server that restarted knows no earlier request and says so.

## Why this is not the server signing for its caller

ADR 0038 and ADR 0062 refuse a server that signs on behalf of whoever
asks, because its signatures would prove only that the server agreed. A
requested probe differs in three points:

- The caller supplies a ticket id and no content, and no event carries the
  caller's name.
- The signer is the pipeline's delegate. The backend holds that key for
  its scheduled runs already (ADR 0042, section 7), and the key signs what
  the served script observed.
- The request changes only when a probe runs that the operator's selector
  admits anyway.

Whoever compromises the server gains the delegate's key, as with a
scheduled pipeline, and no other actor's.

## Consequences

- A stage that waits for a probed fact moves within seconds of the event
  that decides it, where it waited for the next timed run.
- A change that exists only at the forge creates no ticket event. It waits
  for the timed run or for a request, so timed pipelines stay as the
  fallback.
- Each pass costs one indexed query on SQLite. On a file store it lists
  the event directory of every ticket, so a large store belongs in SQLite.
- Pipelines that should share a record name the same actor and the same
  `--reclaim` role.
- The clone lock does not cover a `git fetch` that something other than
  tik runs in the clone. A script avoids that race by fetching to a commit
  id.
- A server of an older build refuses `:on-change` and does not start, so
  the configuration follows the upgrade.

## Alternatives considered

- **A shorter interval for the timed pipelines.** Every sweep probes all
  the tickets its selector picks, so the cost grows with the store and not
  with what changed. Declined.
- **The instant of the triggering event as the claimed time.** Its author
  chooses it, and a request has no such event. Declined.
- **The record inside the cursor file of the pull request source.** That
  file is rewritten as a whole at the end of a sweep and keeps only
  tickets with a pull request, so entries of others would be lost.
  Declined.
- **The caller's own run of the probe, signed as the caller.** It stays the
  default of `tik probe <id>`. A process that trusts only its bridge for a
  fact does not count it.
- **An actor of its own for probes on change.** It needs a second key and a
  role entry and adds no right. `:as` leaves the choice to the operator.
