---
type: decision
status: accepted
date: 2026-12-03
title: bridge pimdir reads a local pimdir store as a spec-conforming reader and hands each message to the shared mail ingest
supersedes: null
---

# ADR 0051: bridge pimdir reads a local pimdir store as its reader

## Decision

Proposed on 2026-12-03 and accepted by the maintainer on 2026-12-13. It is implemented under ticket
8b792c8a of the metio store, as `tik.pimdir` (pure judgements),
`tik.pimdir-store` (the SQLite and blob reads) and `tik.bridge-pimdir`
(the sweep and the watch), all in the CLI module as ADR 0048 places
bridges. The maintainer chose on 2026-12-03 to read neverest's pimdir
store directly instead of piping `himalaya message read --raw` into
`bridge email`. Each choice below names its alternatives, ranked by
security first, then re-use, then performance.

`tik bridge pimdir` claims conformance as `storage-v1.0.0 reader`
(pimdir STORAGE.md §17): it opens `pimdir.db` read-only, takes neither
`owner.lock` nor `objects.lock`, never reads `local/` or `quarantine/`,
and checks every body against its BLAKE3 name before it parses a byte
of it.

### One ingest entry point for every mail bridge

**Each message goes through `tik.bridge/ingest-isolated!`, which calls
`ingest-message!`, the function `bridge email`, `imap` and `pop3` use.**
The pimdir bridge contains no routing, DKIM, block-list, MIME or
loop-guard code of its own. `ingest-isolated!` is the per-message
isolation `bridge imap` and `pop3` already had (`ingest-one!`), made
public and returning the outcome keyword (`:ticket`, `:comment`,
`:dup`, `:auto`, `:own`, `:skip` for a refusal, `:error` for anything
else) so the sweep can tell a final refusal from a failure worth
retrying; `ingest-one!` keeps its boolean answer for POP3's delete.

This is the seam a later filter stage (for example refusing known spam
senders before ingestion) belongs in: `ingest-message!` already refuses
a blocked sender right after the DKIM gate, and a filter added there
applies to all four mail bridges at once. The filter itself is not part
of this change.

Declined: a pimdir-specific copy of the routing (two places to keep
loop-safe); piping into `bridge email` as a subprocess per message
(one JVM or native start per mail, and an exit code instead of an
outcome).

### Reading the store

1. **Read-only and lock-free.** `pimdir.db` is opened through the Xerial
   driver with `SQLITE_OPEN_READONLY`, `PRAGMA trusted_schema = OFF` and
   `PRAGMA query_only = ON`, and a 5 s busy timeout (§4.1). §18 asks a
   program opening a store it did not create to turn trusted schema
   off, which SQLite offers from 3.31; the driver bundles 3.54. A
   reader in WAL mode still uses SQLite's own WAL protocol: it updates
   the read marks in `pimdir.db-shm` and, when no owner left `-wal` and
   `-shm` behind, SQLite creates them with `pimdir.db`'s mode. tik
   writes no file of its own under the store, which a test checks by
   listing the store before and after two sweeps. Declined: SQLite's
   `immutable=1`, which avoids those files but reads torn pages if
   neverest starts during a sweep.
2. **Refusals follow §4.2 and §6 step 2.** A store whose `format` is not
   `pimdir`, whose `format_version` is missing, names a draft or is a
   marker the version order does not read, whose `version` disagrees
   with `format_version` or `PRAGMA user_version`, whose `read_version`
   is above 1, or whose `hash_algo` is not `blake3` is refused with a
   message that says which version is the earlier and what to do. A
   store above `storage-v1` whose `read_version` is still 1 is opened:
   §4.2 forbids a released reader to refuse it, because every column
   this reader names keeps its meaning until a migration raises
   `read_version`. The ordering is tested against the spec's own
   `vectors/versions.json`. This departs from the brief, which asked to
   refuse anything but `storage-v1`; following it would break the
   conformance the bridge claims.
3. **Modes.** A store whose directory or `pimdir.db` another user can
   read or write is refused (§18's SHOULD), as is a directory or
   database that is a symbolic link.
4. **Bodies.** A name is checked against `[a-z2-7]{52}` before any path
   is built from it; `objects/`, the shard directory and the body are
   read without following a link (`lstat`, then `NOFOLLOW_LINKS` on the
   open); a body larger than `:max-bytes` (25 MiB by default) by its row
   or its file is never read; and the bytes read must hash to the name.
   A failing body is a missing one (§7): skipped and reported, never
   moved, since only an owner quarantines.

BLAKE3 comes from commons-codec 1.23.0 (`Blake3`, `Base32`), an Apache
Commons library: pure Java, no reflection, no native code, so the native
image needs no configuration for it, and the bridge is checked against
every object vector of the spec, including the 1,023, 1,024 and 1,025
byte chunk boundaries. Declined: BouncyCastle's `Blake3Digest` (an 8 MB
provider for one digest); a hand-written BLAKE3 (a cryptographic
primitive we would maintain alone).

### Naming the mail to read

The config names collections by `collections.id`, the store-wide id
§14 says a reader addresses a collection by, and names the account
those collections must belong to (`collections.account`, `NULL` when
`:account` is left out). A collection that is missing, holds another
kind than `message/rfc822`, or belongs to another account stops the
sweep with its name. Declined: `collections.name`, a display label
§14 says is never an address; `collections.role` (`inbox`), which the
owner moves to whichever collection the source states and which no
`Sent` or shared mailbox carries.

An entry of `:collections` that ends in `*` is a prefix pattern, such
as `"suppliers/*"`. It is matched on every sweep against the
`collections.id` of the configured account's collections only, and only
`message/rfc822` collections match, so a folder the mail server creates
later is picked up by the next sweep. The prefix is compared literally,
without SQL `LIKE`, whose `_` and `%` would widen it. A pattern matching
nothing is reported on stderr and is no error, since its folders may not
exist yet; an explicit id keeps its strict errors. A `*` anywhere but at
the end of an entry is refused. This serves a mailbox whose server files
each plus-address tag into a folder of its own, created on first use
(Migadu does this for `suppliers+<company>@`). Declined: glob or regular
expression patterns (a wider surface for no named need); matching
`collections.name` (a display label, see above); matching across
accounts (a pattern must not reach mail the config's account does not
own); refusing an empty match (it would stop the bridge until the first
supplier writes).

`:since` (an RFC 3339 UTC instant at seconds precision) is required.
Mail dated before it is never read, undated mail is read, as §13 reads
a scope. Without it, the first sweep against a store holding years of
mail would open a ticket for every message.

### The cursor

**The cursor lives outside both stores, at
`$XDG_STATE_HOME/tik/bridge-pimdir/sweep-<scope hash>-<store hash>.edn`
(or under the config's `:state-dir`), like `bridge github`'s cursors
(`tik.bridge-cursor`).** It holds the last stamp drawn, `purges`,
`store_id`, `incarnation`, the scope it was recorded for (the
pimdir root, account, the configured collection entries with patterns
as written, and `:since`) and, as `:read`, the collection ids the
cursor's stamp covers. §3 forbids a reader to
write into the pimdir store, and a cursor in the tik store would be
committed as if it were evidence (ADR 0013 says a cursor never is).

A sweep reads `store_meta`, the collections and the item list in one
read transaction (one WAL snapshot), then reads the bodies outside it,
so neverest's checkpoints are not held back while mail is parsed.

- A missing cursor, another scope, another `store_id` or incarnation,
  or a recorded stamp above the store's last stamp reads every item of
  the collections since `:since` (§4.5 "a reset").
- Otherwise the sweep reads the items stamped above the cursor in the
  collections `:read` names, and every item since `:since` in a
  resolved collection it does not name, such as a folder a pattern
  matched for the first time. The change stamp is store-wide, so one
  stamp serves every known collection, and a new folder is read like a
  first sweep without resetting the others. A collection that stops
  resolving is dropped from `:read`. A flag
  change restamps an item, so a read message is read again and ingested
  as `:dup`, which writes nothing.
- `purges` moving (a purged item, a renamed or deleted collection) is
  reported and asks for nothing more: ingested mail is never removed
  from the ticket store. A renamed collection then stops the sweep
  because its id is gone.
- A refusal (DKIM, a blocked or unknown sender) and a body problem are
  final and the cursor moves past them; the owner fetching a body again
  restamps its item. An `:error` in a known collection holds the stamp
  below the first failed item, so the next sweep reads it again; an
  `:error` in a collection read from `:since` (every collection of a
  full sweep) leaves that collection out of `:read`, so the next sweep
  reads it from `:since` again and the others keep their place.

A lost cursor is harmless: the full read hands every message to the
idempotent ingest, which answers `:dup` for mail already on record and
writes nothing, so no derivation moves and no effect fires. Declined:
keeping the stamp in `local/` (the owner's, §3), and a per-message
"seen" ledger (a second, unbounded copy of what the ticket store already
deduplicates by content); one stamp per collection (the store-wide
stamp already orders every collection, and one stamp with a set of
covered ids says the same in less state); keying the cursor file on the
resolved set (every new folder would start a fresh cursor and read every
known folder in full again, harmless but growing with the mailbox).

### Watching

`--watch` sweeps, then polls `PRAGMA data_version` every `:poll-ms`
(2 s by default), which changes when another connection commits
(§14.1), and sweeps again when it did. It compares the file identity of
`pimdir.db` on each poll and opens the store again when a restore
replaced it, and opens it again after any failed poll. A multi-store
backend runs it as a `:watch true` pipeline
(`:run ["bridge" "pimdir" "--watch"]`); the backend holds a pimdir
pipeline's config to the strict mailbox rules (DKIM pinned to an
authserv-id, a default actor) and checks that the pipeline's key is
granted to every actor the config may record mail as, as it does for
`bridge imap`. Declined: a filesystem watch on `pimdir.db-wal`, which
fires on every checkpoint and read mark and is platform-specific.

### What stays out

- babashka has neither java.sql nor commons-codec, so the bridge runs on
  the JVM and in the native binary; under bb, `tik bridge pimdir` says
  so. tik's file store is unaffected.
- The `:git` commit of ADR 0049 is not offered here, as for the other
  mail bridges.
- Outbound mail stays with the email sink; this bridge never writes the
  pimdir store or its queue.

## Consequences

- The schema and the object and version vectors of storage-v1.0.0 are
  vendored under `test/pimdir/` (MIT, from the dual MIT or Apache-2.0
  licence), and a test pins their SHA-256 digests, so a fixture never
  drifts from the normative schema; the tests build every store from
  that schema, so its own triggers draw every change stamp.
- A future `storage-v2` that raises `read_version` stops the bridge with
  a message asking for a later tik, until this reader learns it.
- A filter stage for all mail bridges has one place to go.
- A pattern widens what the bridge reads as the account gains folders,
  without a config change; the account boundary and the mail kind are
  what bound it.
