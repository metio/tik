---
type: decision
status: accepted
date: 2026-12-02
title: a long-running server keeps each ticket's derived record in memory, keyed on every input of the derivation and valid until the next instant a time guard can change
supersedes: null
---

# ADR 0052: a server keeps a warm derivation cache keyed on every input

## Decision

Proposed on 2026-12-02 and accepted by the maintainer on 2026-12-13. It is implemented as
`tik.derivation-cache` and used by `tik serve` and the multi-store
backend's store router, under ticket 029b706a of the metio store. Each
choice names the alternatives and why it was taken, ranked by security
first, then extensibility and re-use, then performance.

**A long-running server keeps one derived record per ticket in memory
and answers the board, `/tickets.edn` and `/board.edn` from it. A record
is served only while every input of its derivation is unchanged and the
instant asked about lies inside the window in which no time guard can
change its verdict; otherwise the ticket is derived again.** One-shot
commands keep the `.derived-cache.json` path they had.

1. **The key names every input of the derivation.** Derivation is a pure
   function of the ticket's events, its pinned definition, the store's
   role register and now. Verification additionally reads the actors
   file and the trust files. The key holds:
   - the *event token*: a digest of every file name in the ticket's
     `events/` directory. Event files are content-addressed, so a new
     event, a new signature sidecar, a migration to another definition
     or a pack is a new name. Pack files (`events.*`) may keep their
     name across a repack, so their size and modification time are
     digested too. The names are listed again only when the directory
     may have changed: a directory whose modification time equals the
     one read just before its last listing, which was then already
     older than two seconds, and which holds no pack, keeps its token
     without a listing. Adding, removing or renaming a name sets the
     directory's time to the moment of the change, so only a change in
     the same timestamp tick as the recorded time could hide, and that
     tick lies at least two seconds before the listing (git's
     racy-clean rule). A pack is rewritten under its own name, which
     leaves the directory's time alone, so a directory holding one is
     always listed. A store without event directories, the SQLite
     store, names the event set by the ticket's change token
     (`Changes` of the store protocol, ADR 0020):
     `<generation>.<table id>.<number>`. The number is the one the
     store's triggers gave the ticket at its latest change, the table
     id names the filling of the table the number comes from, and the
     generation is a random value the process draws when it opens a
     database file, so a token of a file that was replaced under its
     path, also by an older copy of itself, matches nothing. A pass
     over the store asks one question, what changed since the cursor
     of the pass before. Such a token holds within one process only,
     and no record kept on disk may be keyed by it;
   - the *definition stamp*: the size and modification time of the
     archived definition the ticket pins. The archive is
     content-addressed, but a file edited in place keeps its name, and
     the stamp notices it. A ticket whose pin is not archived derives
     under the mutable named file and is never cached;
   - the *store salt*: the digests of `roles.edn`, `actors`,
     `signatures.edn` and `pq-signers`. Any change to who counts makes
     every record of the store stale;
   - the *validity window* (decision 2).

   Keying on the ticket's DAG heads alone was declined: the heads do not
   change when a signature sidecar is added or a definition is
   re-archived, and reading them needs the events parsed, which is the
   cost the cache saves. The directory listing is the cheapest input that
   changes whenever the event set does.

2. **Time guards bound the window explicitly.** Time enters a derivation
   in three places: the fold clamps an event claimed after now to now,
   `:elapsed-since` compares now with creation plus a duration, and
   `:attested-within` compares now with an attestation's instant plus a
   duration. Every verdict is constant between the instants `at` and
   `at + d`, for each event's `at` and each duration `d` that a time
   guard of the definition names. A record derived at `t` is therefore
   valid on `[t, h)`, where `h` is the first such instant at or after
   `t`. The set is taken over every event, not only those a guard reads,
   so `h` can only come early. A record is never answered for an instant
   before the one it was derived at. A duration that does not parse, or
   an event instant that is not an `Instant`, makes the record valid for
   no later instant.
   - *Never caching a ticket whose definition uses `:attested-within`*,
     what `.derived-cache.json` does, was declined: its verdict changes
     only at instants known from the log, so the window handles it as
     exactly as `:elapsed-since`. No definition in the metio store used
     either guard on 2026-12-02, so there every record is valid until
     one of its inputs changes.
   - *A fixed time-to-live* was declined: it either serves a verdict past
     the instant it changed or re-derives far more often than needed.

3. **The cache holds nothing verification would refuse.** Derivation
   credits only the events a composite signature or the migration
   anchor covers (ADR 0055 point 6), so a record rests on signature
   verdicts. The inputs of those verdicts are in the key: the sidecar
   names in the event token, and `actors`, the anchors and the reader's
   pin in the store salt. A change of trust therefore re-derives, and a
   cached record is exactly what a fresh derivation over the same inputs
   would produce. The delegations and bindings on the identity registry
   are in no key part, so a record whose credit asked the registry is
   never cached. A ticket that fails to derive is shown as an error
   record and never cached, so a transient failure does not outlive the
   request.

4. **It is porcelain and lives in memory only (ADR 0013).** Nothing is
   written to disk; `clear!` throws the cache away at the cost of one
   cold board. `verify` never reads it. State is keyed by the canonical
   store root, so one store of a multi-store backend never answers from
   another's records. Persisting the records beside the store, as
   `.derived-cache.json` does, was declined for the server: a cold start
   is a few seconds once, and a file is one more place where an edited
   copy could be read as the truth.

5. **One derivation pass per request.** Each request binds a scope;
   every lens of the response reads the same records, derived at one
   instant, and the role register is read once per pass and only when a
   record has to be derived. Definitions are parsed once per archived
   file and stamp, and each definition's stamp is read once per pass.
   Tickets derive independently, so a pass first probes every ticket's
   entry in chunks of 64 (a stat and a comparison each), then derives
   only the misses in parallel (`pmap`, whose threads carry the bound
   store context); on a copy of the metio store parallel derivation
   halved a cold pass, from about 6.5 s to about 3.2 s in process, and
   probing in chunks instead of one task per ticket keeps a warm pass
   over 1546 tickets at about 20 ms.
   Every view of a request reads only these records. Whether a
   `[:link :depends-on]` upstream is settled is read from the
   upstream's record in the same pass, never from its log, so a warm
   inbox reads no ticket's events, and how long a ticket has been quiet
   is measured from its record's last event at the request's instant.
   A server starts one pass per store in the background as soon as it
   listens, so the first request usually finds the records warm; a
   request that arrives earlier derives what it needs itself.
   - *Seeding the records from `.derived-cache.json`* was declined: its
     rows are keyed on neither the actors nor the trust files, and carry
     no explanation of what blocks each stage.
   - *Digesting each event token* was declined: comparing the sorted
     names costs less, and only the entity tag digests them, once per
     derivation.

   **A request about one ticket reads one ticket's record.** `status`,
   `explain`, their receipts and the page `/explain/<id>` take the
   record of their ticket, and of each ticket it links to, through
   `record-of`. It probes that ticket alone and derives it when its key
   no longer matches, without a pass over the store and without waiting
   for the pass a starting server runs. The request's scope keeps the
   record, so the answer and its receipt rest on the same one. `log` and
   `actions` need the events: they read their own ticket once, and the
   receipt names the heads of that reading.

   **The trust inputs are kept between requests.** Authentication and
   the trust digest need every trust input, with `actors` parsed.
   `tik.trust-memory` keeps them per store root under the name, size,
   modification time, change time and inode of each file, and looks at
   those on every request, so a key removed from `actors` is refused at
   the next one, also when the file was rewritten with its size and
   modification time kept. Inputs read within two seconds of a change to
   one of them are used once and not kept. This holds for every store
   whose trust inputs are files below its root: a file store, a replica
   over one, and a SQLite store, whose inputs lie beside `tik.db`. Any
   other store reads them on each request.

6. **HTTP: a weak ETag and gzip.** `/tickets.edn` and `/board.edn` carry
   a weak entity tag, a digest of the salt and of each ticket's token,
   stamp and window, and answer 304 to an `If-None-Match` that names it.
   A record that is not cached digests the instant it was derived at, so
   its tag never repeats; a restarted server derives at new instants, so
   tags do not survive a restart or a code change. The tag is weak
   because gzip may encode the same answer as other bytes. A body of at
   least 8192 characters is gzipped for a client that accepts it. Since
   an unchanged tag means the same bytes, the server keeps the last
   body of each tagged endpoint and its gzip encoding, and renders and
   compresses again only for a new tag. The
   HTML board `/` carries no tag: its rendering is the board's concern.
   - *A strong tag per encoding* was declined as needless: no client
     here ranges over these bodies.
   - *Brotli* was declined: the JDK has no encoder, and gzip already
     shrinks the repetitive EDN and HTML to a small fraction.

7. **`/board.edn` is the board's data API.** It answers every ticket's
   record (id, title, process, current and reached stages, settled and
   parked, facts, what blocks each next stage, who can act next, links
   and heads), so a
   board that renders in the browser, or any tool, reads the derived
   state without parsing HTML.

   A record whose explain fails keeps every field that does not come
   from it and carries the message as `:blocks-error` in place of
   `:blocks` and `:contributions`; its `:acts-next` is `{:kind :unknown}`
   with the same message. Such a record is not kept past the request.
   Every reader of the blocks or the contributions asks
   `tik.derivation-cache/unexplained` first, so a ticket whose explain
   fails is named and never read as a ticket without work.

8. **The cache sits in the core module of ADR 0048.** `tik.derivation-cache`
   reads only the store's own inputs and requires nothing a server owns,
   so the CLI's one-shot lenses can derive through it as well. Its
   lifecycle, the warming pass (`warm-in-background!`) and the
   per-request binding of `*warm*` (`request-scope`), is called only from
   `tik.serve` and the backend's store router, which ADR 0048 places in
   the server module.

9. **The sync API remembers which tickets are plain, by the same rule.**
   A write whose signature the line of its key in `actors` does not
   decide, such as one by a delegated or bound key, needs the
   identity-registry tickets, and finding them means reading a create
   event of every ticket. `tik.registry-memory` keeps, per handler and so
   per store, the tickets that hold a create event of another process,
   each with the event token and directory time of point 1. A ticket
   whose token changed is read again, and a store without event
   directories is scanned in full. Registry tickets are never
   remembered: their logs and sidecars are read at every write that needs
   them, as are `actors`, `oidc.edn` and `jwks/`, so a delegation, a
   binding or a quarantine counts from the next write on.
   - *Feeding the memory from admissions* was declined: other processes
     write into the store and `tik quarantine` takes events out of it, so
     it would need the check against the directory anyway, and with that
     check an admission adds nothing.
   - *Asking the warm records' `:registry?`* was declined: a record is
     derived over credited events, and credit may need the registry.
   - *Filling the memory at server start* was declined: a store whose
     writers all sign with keys of `actors` never needs it. The first
     write that does costs one full scan.

   What stays hidden is a registry create event written past the
   admission gate into a plain ticket whose directory time was then set
   back, or one written into an existing event file, which then no longer
   hashes to its name. Until the directory changes or the server
   restarts, such a registry grants nothing, a key it binds to a second
   actor keeps counting for the first, and a fact only it credits stays
   uncredited, so a `:not` guard over it may hold. The warm records
   accept the same residue.

## Context

On 2026-12-01 the live backend took 4.1 s to answer `/s/metio/` and
7.6 s the second time, for 1233 tickets: the board derived every ticket
on every request (`all-ticket-ctx`), and `.derived-cache.json` was not
used by the board at all. The measurements before and after this change
are in the kajero notebook under `tik:029b706a-664a-4091-a422-68c480581296`.

kajero's performance work took the same shape: an in-memory index as a
decorator over the signed files, values computed once per request
rather than per entry, and signature verdicts never persisted. This
decision follows it.

## Consequences

- A warm request over the whole store costs one stat of each ticket's
  `events/` directory (a listing for one changed within two seconds of
  its last listing, or holding a pack), a listing of `tickets/`, four
  small file digests and the rendering; the tagged data endpoints skip the rendering while
  their tag holds. On a copy of the metio store (1546 tickets) a warm
  `/` took about 60 ms and `/board.edn` about 20 ms in process on the
  JVM, against about 1 s and 0.2 s before (kajero, under the ticket
  67e1d224 of the metio store).
- A warm `status` or `explain` costs a stat of the `events/` directory of
  its ticket and of each linked one, the store salt, a stat of each
  trust input and the rendering. It does not grow with the number of
  tickets.
- Memory grows with the number of tickets: one record each, without the
  events. What `status` and `explain` print beyond the board's fields
  (`:lens`) is part of the record, about 7 MB for a store of 3349
  tickets, and the trust inputs are held once per store.
- The SQLite backend has no event directories. A warm request asks its
  database one statement over the index of `ticket_heads_v1` and reads
  no event. A read-only store, and a database the process may not
  write and that holds no such table, answer from the inventory: two
  statements over the ids and names, no event bytes, and every ticket
  compared at every pass.
- `.derived-cache.json` does not key on the actors or trust files. That
  is unchanged here, since one-shot listings derive no verdicts either.
