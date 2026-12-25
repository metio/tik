---
type: decision
status: proposed
date: 2026-12-25
title: A request may be held for up to 25 seconds while a derived list keeps the digest its caller names, one shared look per store and interval serves every held request, and the server keeps no subscription
supersedes: null
---

# ADR 0064: A held read answers when a derived list changes

## Decision

`GET v1/waiting?role=R&known=<digest>&wait=<seconds>`, asked by `tik
waiting --role R`, answers the open tickets with a current stage whose
`:waits-on` is `R`, and a digest of that list. When `known` is the
digest of the current list, the server holds the request until the
digest differs or the wait ends, and then says that nothing changed.

**The digest carries the state.** A first connect, a restart, a lost
connection and another replica of the server are one case: the client
sends the digest it holds, or none, and gets the whole list when it
differs. The server keeps no registry of clients, no cursor and no
stream. The digest is the content address of the list, which holds no
clock reading, so replicas over the same events, definitions and roles
agree on it without talking to each other (ADR 0021).

**What changes a row.** `tik.next/owed` derives per waiting role the
stages, the event each was last entered by, the steps the role owes, and
per signer a digest of the events that the guards behind those stages and
steps read (`tik.guard/reads`). So a new step, a stage left and entered
again by events, and a repeated input each change the digest, and an
unrelated event does not. The digests are kept per signer so that a client
can tell its own writes apart. The server drops no event by its actor,
because one actor may hold several roles.

**One look serves everybody.** A look is one warm pass over the store
(ADR 0052) in a request scope of its own (`tik.hold`). While at least one
request is held, a look starts every 5 seconds, and an admitted `submit`
brings the next one forward, at most one a second. All held requests of
the store read the same look. Nobody waiting means no look. Correctness
rests on the interval alone: a write through MCP, a bridge or the CLI on
the host, a changed `roles.edn` and a time guard that passes reach the
list without telling anyone.

**One bound for every held request.** The server lowers a wait to 25
seconds, below the front end's idle timeout of 30. The connection's
assertion is checked when the request starts, so a revoked key is
answered for at most that long. `:actor/held` (16) bounds how many
requests one actor may have held in a store. A server that has not
finished its first look by the bound answers `503 read/warming`.

The hold is not specific to roles. Another read that wants to wait uses
the same looks, bound and limit.

## Context

The dispatch loops of the metio roles read the board every 300 seconds
and explain tickets to find their work, so a ticket waits for minutes
before its role looks at it. `tik notify` is a local socket and compares
stages, and ADR 0040 keeps it off the network. ADR 0062 gives a client in
direct mode derived reads, but none that says when to read again.

## Alternatives considered

- **A push stream or a subscription registry.** State per client that has
  to survive a restart and be cleaned up. A digest in the request needs
  neither.
- **A cursor or change counter.** It differs between replicas, as the
  epoch of `v1/changes` does.
- **Computing who waits when an event is written.** Time, roles and an
  upstream ticket change the answer without a write to the ticket, and
  not every writer passes `v1/submit`.
- **The event a stage was entered by as the only mark.** It misses a
  second input at the same stage.
- **A `wait` on `v1/tickets`.** An older server ignores the parameter and
  answers at once, which a loop would read as a change.

## Consequences

- A role learns of a submit within a second or two and of any other
  change within the interval plus one look.
- An idle client still renews its request when the wait ends.
- A stage that time or `roles.edn` alone took away and brought back
  between two looks leaves the digest as it is. The role then owes the
  same work on the same evidence.
- Only declared `:waits-on` is listed. A ticket whose stages name no role
  is found through `acts-next`.
- Under babashka's http-kit, with its fixed worker pool, no request is
  held: `wait` counts as 0.
