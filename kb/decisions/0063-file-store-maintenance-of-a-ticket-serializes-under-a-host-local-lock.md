---
type: decision
status: proposed
date: 2026-12-22
title: Packing and quarantining a ticket of the file store serialize under a host-local lock, and readers follow the writers' order without taking it
supersedes: null
---

# ADR 0063: File-store maintenance of a ticket serializes under a host-local lock

## Decision

`pack!` and the file store's `quarantine!` hold an exclusive lock per
ticket for their whole run. The lock is a `FileChannel.tryLock` on
`<root>/.locks/<ticket-id>.lock` plus an in-process claim, the mechanism
the committing bridge already used for the store's lock (ADR 0049), now
in `tik.store.lock` so the store does not depend on the CLI. Reads,
`append!`, sync and derivation never take it. A reader follows the
writers' order instead: a writer installs a pack, renames its index into
place, deletes loose files, then deletes superseded packs, so a reader
lists and reads loose files first and reads the index after. A loose
file that vanished after the listing is skipped, since the later index
holds it, and a pack that vanished after its index was read is read
again through the index that replaced it.

## Context

A ticket's events directory has one pack index, `events.pack.idx`, which
names one pack. `pack!` read the index, listed the loose files, wrote a
new pack and index, and deleted the loose files it had listed and every
other pack. Two runs on one ticket could interleave so that each deleted
the other's pack, leaving an index that named a deleted pack and no
loose files. A run could also install an index that lacked an event a
concurrent run had already packed and whose loose file it had deleted,
losing the event. A quarantine deleted a loose event after its own
repack, so a concurrent pack could fold the event back in. Readers that
raced a pack failed with a raw `NullPointerException` or
`NoSuchFileException` on a vanished loose file, or with
`:pack/unreadable` on a vanished pack.

Packing runs as `tik pack`, a separate process against a root that a
`tik serve` process may also use, so the exclusion has to hold between
processes, and the lock lives outside `tickets/`, which listings,
exports, verify and the derivation cache (ADR 0052) read.

## Why ADR 0021 still holds

The lock excludes processes of one host that share one store directory.
No replica waits on another replica, no event's id, bytes or `:at`
depends on it, and nothing on 0021's correctness path - the log, reads,
derivation and convergence - passes through it. A replica that never
packs converges exactly as before, and the events a pack holds are the
same events, byte for byte, as the loose files it replaced. ADR 0021
grants no exemption for maintenance, and this record claims none: the
lock is admissible because it orders only the rewriting of one host's
files. ADRs 0049 (a committing bridge's store lock) and 0042 (one child
process per pipeline) are the precedents for host-local exclusion
outside the log.

## Alternatives

- **A lock-free pack format.** Immutable per-pack indexes named by their
  content, a union of every index on read, and deletion of a pack only
  when an index strictly dominating it is in place. It needs no lock, but
  it changes the on-disk format that verify L0, export, bundles and the
  derivation cache key read. That cost is out of proportion for a fix,
  and the format is deferred.
- **Deleting only the pack the starting index named.** A repack with
  nothing new produces the same content address, so this would delete
  the live pack, and it does not prevent the lost update.

## Consequences

- `tik pack` skips a ticket whose lock is held, says so and exits 0 in
  its sweep of settled tickets; given an explicit id it fails.
- A quarantine waits up to 30 s for the lock and then fails loudly.
- `pack!` takes `:wait-ms` and throws `:store/busy` when the lock stays
  held, and `:store/lock-failed` when the lock file cannot be opened.
- `read-event` throws `:event/missing` for an absent file.
- A store kept in git ignores `/.locks/`; the lock files are empty and
  stay in place, since deleting one another process holds open would let
  two holders lock different files.
