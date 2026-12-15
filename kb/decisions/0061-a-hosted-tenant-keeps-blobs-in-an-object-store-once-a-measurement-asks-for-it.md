---
type: decision
status: proposed
date: 2026-12-15
title: A hosted tenant keeps its blobs in an S3-compatible object store, encrypted per object and named by a keyed hash, while events, sidecars, definitions and trust inputs stay in its SQLite store, and the backend is built only once a measurement asks for it
supersedes: null
---

# ADR 0061: A hosted tenant keeps blobs in an object store once a measurement asks for it

## Decision

Proposed on 2026-12-15 under ticket 71a90379 of the metio store. Not
accepted and not implemented. It is the record ADR 0057 part 4 leaves to
"its own ADR" for an object store, narrowed to blobs: ADR 0050 part 7's
object-store row for whole stores stays open. It was written against tik
origin/main 5c037a9a. Each choice names the alternatives, ranked by
security first, then extensibility and re-use, then performance; what
this record could not check is listed under "Unverified".

**A hosted tenant's blobs may live in an S3-compatible object store
while everything derivation reads stays in the tenant's SQLite store:
events, sidecars, archived definitions and trust inputs. The object
store holds ciphertext only: each blob is encrypted by tik-server with a
key of its own under AES-256-GCM, and that key is wrapped under a key
per tenant that never reaches the object store. Objects are named by a
keyed hash of the blob's address, so the provider cannot confirm that a
tenant holds a known file. Every read decrypts, authenticates and
recomputes the blob's SHA-256 before a byte is returned. Each tenant
has its own bucket where the provider allows it, else its own prefix,
and always its own credential. The backend is not built until a
measurement on the hosted service shows that blobs no longer fit beside
the tenant's SQLite store.**

### 1. What moves and what stays

**Only the `BlobStore` seam (`src/tik/store/protocol.cljc`) moves.** On
origin/main the SQLite store keeps events and sidecars in `tik.db` and
delegates definitions, trust inputs and blobs to files below its
directory (`tik.store.sqlite`, whose docstring says so):
`processes/by-hash/<hash>.edn`, the trust files at the root, and
`blobs/<ticket>/<hash>`, through the file store's `put-blob-file!` and
`blob-file-bytes` (`src/tik/store/file.clj`).

- **Blobs** (comments' bodies and attachments, ADR 0014) move to the
  object store. Derivation never reads a blob (ADR 0014, ADR 0050
  part 2), so a slow or missing object can delay a download and never a
  stage.
- **Archived definitions** stay on the node, moved from files into a
  `definitions` table of `tik.db`. Every derivation reads the definition
  its ticket pins, the archive is small, and a stage must not wait on a
  network.
- **Trust inputs** stay on the node for the same reason, as files or a
  table; ADR 0060 moves most of them into the register's events anyway.
- **An index of blobs** lives in `tik.db`:
  `blobs(ticket, hash, object, bytes)`. It answers `blob-hashes`
  without listing the bucket, counts usage for the quota of `tik.limits`
  (`:store/blob-bytes`, one GiB by default), and names the objects a
  restore must find. It is disposable (ADR 0013): every object carries
  its ticket and hash in its encrypted header (point 3), so listing the
  bucket and reading the headers rebuilds it.

### 2. Content addressing and integrity on read

**A blob is named by its SHA-256 address, as `put-blob!` already
requires (`:blob/mismatch` for bytes that do not hash to their name).
`blob-bytes` of the object-store backend returns bytes only after the
envelope authenticates and the plaintext hashes to the requested
address; otherwise it answers nil, as for an absent blob, and records a
refusal with the reason `:blob/corrupt`.** Today `blob-file-bytes`
returns a file's bytes without hashing them (`file-bytes`,
`src/tik/store/file.clj`); the check is new, and costs one SHA-256 over
bytes that already crossed a network.

- **Writes** go object first, index row second. A crash between them
  leaves an object nobody indexes, which a sweep removes after a day; it
  never leaves an index row without its object.
- **Add-only.** A put uses a conditional write that refuses to replace
  an existing object (`If-None-Match: *` where the provider offers it).
  Where it does not, a put after a `HEAD` that found the object answers
  `:present`; a racing second writer replaces one valid ciphertext of
  the same plaintext with another, which changes no answer.
- **Deletion** (ADR 0017) deletes the object and the index row. The
  bucket keeps no noncurrent versions beyond seven days, so an erasure
  reaches the provider's storage within a week; backups follow their own
  retention (point 5).

### 3. Encryption at rest

**Each blob is sealed by tik-server before upload:**

- a random 256-bit content key per object, used once, with AES-256-GCM
  and a random 96-bit nonce; the additional data binds the tenant's
  store name, the ticket and the blob's address, so an object copied to
  another name, ticket or tenant fails to open;
- the content key wrapped with AES-256 key wrap (RFC 3394) under the
  tenant's key-encryption key, stored in the object's header beside the
  ticket and address, which are encrypted under the same tenant key;
- the tenant's key-encryption key stored on the node, wrapped twice:
  under the service's master key, which the operator keeps outside the
  object store and outside the tenant's directory, and under an offline
  recovery key of the operator through a hybrid ML-KEM-1024 and ECDH
  P-384 key encapsulation, so losing the node's master key loses no
  tenant's blobs.

Every symmetric primitive is 256-bit, which keeps about 128 bits against
a quantum search. The one public-key step, the recovery wrap, is hybrid,
which is ADR 0055's direction for confidentiality as well as for
signatures: it holds as long as either ML-KEM-1024 or ECDH P-384 does.
The provider's own server-side encryption may be switched on as well;
it is never what tik relies on, since the provider holds its keys.

The object's name is `HMAC-SHA-256(naming key, ticket ‖ address)` in
hex, below the tenant's prefix, with a naming key per tenant derived
from its key-encryption key. Two tenants holding the same file produce
unrelated objects, and the provider cannot test whether a tenant holds
a file whose hash it knows.

These keys protect confidentiality at rest and sign nothing, so they
are no exception to ADR 0038, whose rule is about signing keys. A
compromised tik-server process can read every blob of the tenants it
serves, as it can read their events today; encryption at rest protects
against the provider, a leaked bucket credential and a lost backup.

### 4. Tenant isolation

**One bucket per tenant where the provider permits as many buckets as
tenants, otherwise one prefix per tenant in a shared bucket; in both
cases one credential per tenant whose policy reaches only that bucket or
prefix.** tik-server opens a tenant's object client inside the tenant's
request context (ADR 0041 point 1), with that tenant's credential, so a
missing scope in tik's code reaches only one tenant's objects. The
server holds every tenant's credential, as it holds every tenant's
SQLite file, so a compromise of the server is bounded by point 3's
encryption against the provider and by nothing against the server
itself. The administrative interface of ADR 0057 part 3 creates the
bucket or prefix and the credential when it provisions a tenant, and
removes them after export when the tenant leaves.

### 5. Backup and restore by union

**The object store is a copy of its own, and a backup copies its
ciphertext objects to a second location under another credential,
versioned with a retention the operator sets. A restore follows
ADR 0057 part 5: the SQLite snapshot first, then the union of every
other copy.** For blobs, the restore walks the index and every
`:artifact/attach` event, and fetches each blob the bucket lacks from,
in order, the backup objects, the tenant's git export (the export job
writes blobs, `source-bytes` in `cli/tik/store_export.clj`) and the
replicas that hold it (`tik remote blob` fetches one today). A blob none
of them holds is reported as absent, which ADR 0014 calls a truthful
verification result. Every blob enters through `put-blob!`, so its
address is checked on the way in. Restoring the tenant key-encryption
key uses the master key or the recovery key; without either, the
objects are unreadable, which is why point 3 wraps it twice.

### 6. The contract tests

**The backend enters the hosted release only by passing
`tik.store-contract-test` with the SQLite store behind it**, including
`every-backend-stores-and-deletes-blobs-by-hash` (round-trip, `:present`,
blobs belonging to their ticket, `:blob/mismatch`, deletion and reported
absence, a malformed address refused),
`every-backend-archives-definitions-by-their-hash` for the definitions
table, and `a-read-only-sqlite-store-refuses-every-seam-write`. The
suite runs against an in-process double of the S3 API in every build,
and against a real S3-compatible server in the merge queue; the second
needs that server in the toolchain, a change of its own.

### 7. The trigger

**The backend is built when a ticket records, from the hosted service's
own metrics (ADR 0057 part 6), one of these, and not before:**

1. blobs make up more than half of the disk a hosted node is planned to
   use, summed over its tenants;
2. a tenant needs a blob quota larger than one node's disk can hold
   beside its SQLite store;
3. snapshotting a tenant's directory, blobs included, takes longer than
   the restore-time target the hosted terms promise.

Until then blobs stay files below the tenant's directory, as today, and
are snapshotted with it. No tenant ran on the hosted service when this
was written, so none of these has been measured.

### Ranked alternatives

1. **Chosen: blobs only, sealed by tik-server, named by keyed hash,
   bucket or prefix and credential per tenant, built on a measured
   need.**
2. **Blobs as rows of `tik.db`.** One file holds everything and the
   snapshot is atomic. Every snapshot then copies every blob again, the
   SQLite file grows with attachments that derivation never reads, and
   it fits on one node no better than files do. Declined as the answer
   to the trigger; it does not relieve the disk.
3. **The provider's server-side encryption only.** The provider holds
   the keys and reads the plaintext. Declined as the protection; allowed
   in addition.
4. **Objects named by the plain address.** Simpler and deduplicates
   across tenants, and lets the provider confirm which known files every
   tenant holds. Declined.
5. **One shared bucket and one credential for every tenant.** A missing
   prefix in tik's code would read another tenant's objects. Declined.
6. **The whole store in the object store**, as ADR 0050 part 7's table
   sketches. Every derivation would read events over a network, and the
   conditional-put semantics differ by provider (ADR 0050 "Unverified").
   Left open; it needs a measured need of its own.
7. **A network file system mounted below the tenant directories.** No
   change to tik, and the operator's file system then decides isolation,
   integrity and encryption, outside the contract tests. Declined.

## Context

### What exists on origin/main

- `BlobStore` is a seam of its own with `put-blob!`, `blob-bytes`,
  `blob-hashes` and `delete-blob!`; a put checks the address, a read
  does not.
- The SQLite store keeps blobs as files in `blobs/<ticket>/<hash>` below
  its directory; the file store keeps them in `tickets/<id>/blobs/`.
- The sync API serves and accepts one blob per request
  (`GET`/`PUT v1/blob/<ticket>/<hash>`, `tik.sync-server`), within a
  request bound of 64 MiB and the store's blob quota, and a replica
  fetches blobs lazily.
- The git export writes blobs into the tenant's checkout.

### Accepted and proposed records this builds on

ADR 0014 (artifacts and verifiable absence), ADR 0017 (only blobs are
deleted), ADR 0020 (the EventStore contract), ADR 0038 (no signing key
in the server), ADR 0050 parts 2 and 7, ADR 0055 (post-quantum
direction), and ADR 0057 parts 4 to 6 (proposed).

## Open choices

Each carries a recommendation for the maintainer.

1. **Where the master key lives.** Recommended: a file readable only by
   the server's user on the node, outside the tenant directories, until
   the hosting layer offers a key service whose use was reviewed.
2. **The thresholds of point 7.** Recommended as written; the
   restore-time target belongs to the hosted terms, which do not exist
   yet.
3. **Erasure in backups.** A blob deleted under ADR 0017 survives in the
   backup's retention and in the tenant's git export history.
   Recommended: a backup retention of 30 days, named in the hosted
   terms; the git export is the tenant's own repository.

## Unverified

- Which S3-compatible providers honour `If-None-Match: *` on a put;
  ADR 0050 lists the same question.
- How many buckets the candidate providers allow per account, which
  decides between a bucket and a prefix per tenant.
- Which hybrid KEM construction pasejo uses, which the recovery wrap
  should share; not read for this record.
- Whether the native image can carry an S3 client without reflection
  configuration of its own; no client was tried.

## Consequences

- A new backend wraps the SQLite store and replaces its `BlobStore`;
  `tik.db` gains a `definitions` table and a `blobs` index.
- `blob-bytes` gains an integrity check on read, and a corrupt object
  reads as absent with a recorded reason.
- Provisioning creates a bucket or prefix and a credential per tenant,
  and the operator holds a master key and an offline recovery key.
- Nothing is built until a ticket records the measurement of point 7.

## Tests an implementation needs

- The contract suite of point 6 against the in-process double, and in
  the merge queue against a real server.
- An object altered by one byte, an object copied to another name,
  another ticket or another tenant's prefix, and an object sealed under
  another tenant's key each read as absent with `:blob/corrupt`.
- A crash between the object put and the index row leaves the index
  without the blob, and the sweep removes the object.
- Two concurrent puts of the same blob both answer `:stored` or
  `:present`, and the blob reads back.
- The index rebuilt from the bucket equals the index it replaces.
- A restore with an emptied bucket fetches every blob from the backup,
  the git export or a replica, and reports the rest absent.
- A tenant's credential cannot list, read or write another tenant's
  bucket or prefix (against the real server).
- The recovery key unwraps a tenant key when the master key is gone.
