---
type: decision
status: accepted
date: 2026-12-03
title: One tik CLI speaks a local store or a remote one through a verified local replica, and the server verifies, gates and stores what clients sign, behind the EventStore seam
supersedes: null
---

# ADR 0050: One CLI speaks a local or a remote store

## Decision

Proposed on 2026-12-03 under ticket 227ad759 of the metio store and
accepted by the maintainer on 2026-12-03, together with the
recommendation of every choice under "Resolved choices". Nothing is
implemented yet; the order in which it lands is part 10. It was written
against tik origin/main cd406e4b. Each choice names the alternatives,
ranked by security first, then extensibility and re-use, then
performance, and what this record could not check is listed under
"Unverified".

Revised on 2026-12-12 by the maintainer's decision under ticket
2fdcbbec of the metio store: metio phase 1 serves the store from SQLite
instead of from its git checkout, and the git export writes the file
layout of a store of any backend into a separate checkout (parts 7
and 9).

**The tik server becomes a product that serves stores over HTTPS, and the
`tik` CLI speaks a local store as today or a remote store through a local
replica it keeps in sync. The same verbs work in both modes, because in
remote mode every verb still reads and derives from a local EventStore:
the replica. Writes are signed on the client, appended to a local outbox
and submitted; the server verifies each event's bytes, parents and
signatures, checks that its actor is the authenticated one, applies the
store's write policy, which includes the derived frontier for gated
actors, and only then stores it. It never signs for a caller. The
storage behind the server is an EventStore backend (file, SQLite,
PostgreSQL or an object store), and git becomes an export and backup of
a store instead of the way agents share it.**

### 1. Naming a remote store

**A remote store is a local directory holding a `remote.edn`, created by
`tik clone <url> [dir]`. `TIK_ROOT` and the upward discovery stay as they
are and find that directory; a store root holding `remote.edn` is a
replica of the store the file names.**

```clojure
{:url "https://tik.example.org/s/metio"
 :trust {:actors "sha256-…" :register "<register ticket id>"}
 :freshness "PT2S"}
```

- `:url` names the server and the store path (`/s/<store>`, the routing
  of ADR 0041). Only `https` is accepted, except `http` to a loopback
  address, where `tik serve` runs today.
- `:trust` pins the store's trust base on the client (part 4).
- `:freshness` bounds how old a pull may be before a read pulls again.

`TIK_ROOT` may also name a URL directly. The CLI then uses a replica
directory below `$XDG_STATE_HOME/tik/remotes/<host>/<store>-<digest>/`,
the digest taken over the whole normalised URL, created on first use, so a script can address a store without a clone step. The
replica directory is the store root in both forms, and every verb
resolves the store the way `tik.cli-core/root` does now
(`cli/tik/cli_core.clj:68`).

Ranked alternatives:

1. **Chosen: a replica directory with `remote.edn`, a URL in `TIK_ROOT`
   as shorthand.** The trust pins live in a file the user controls and
   can review, offline work has a place to live, and store discovery,
   `.tik-facts.edn` markers and the per-root caches keep working. The
   45 call sites that open files under `(root)` directly (counted with
   `grep -n "io/file (root)\|(root) \"" cli/tik/*.clj`) keep a real
   directory to open.
2. **A new `TIK_REMOTE` variable beside `TIK_ROOT`.** Two variables
   that can disagree, and a precedence rule every script must know.
   Declined.
3. **A pure URL with no local state.** Every read becomes a network
   round trip, nothing works offline, and the pins have nowhere to live
   except a flag. Declined as the default; it survives as the
   trusted-server fast path of part 4.

### 2. What the wire carries

**The client keeps its replica in an existing EventStore (file or
SQLite) and wraps it in a `RemoteStore` that implements the same
protocol (`src/tik/store/protocol.cljc`): reads come from the replica,
and `append!` and `put-sidecar!` go to the outbox and are submitted. The
wire protocol is a small, versioned object-sync API over content
addresses; it carries exact bytes and never derived state.**

The objects the wire carries are the ones a store already holds as
content-addressed or detached files:

- events, as their canonical stored bytes (ADR 0007), named by id;
- sidecars (`.sig.`, `.pqsig.`, `.witness.`, `.pqwitness.`), as bytes,
  named as the file store names them;
- pinned definitions, `processes/by-hash/sha256-<hex>.edn`, as bytes;
- blobs, by hash, fetched lazily and never required for derivation
  (ADR 0014, ADR 0017);
- the trust inputs that live as files beside the events today:
  `actors`, `pq-signers`, `signatures.edn`, `jwks/`, the binding policy
  and, until ADR 0039 replaces it with a register ticket, `roles.edn`.
  Each is served with its digest so the client can compare it to its
  pin.

The endpoints, all below `/s/<store>/v1/`:

| Endpoint | Does |
|---|---|
| `GET heads` | per ticket, the sorted head ids, and a cursor |
| `POST want` | takes ticket ids with the heads the client holds; returns the missing events, their sidecars and the definitions they pin |
| `GET changes?since=<cursor>` | tickets whose heads changed after the cursor |
| `POST submit` | takes events and sidecars; answers per event `stored`, `present` or `refused` with a reason |
| `GET blob/<hash>`, `PUT blob/<hash>` | one blob, checked against its hash on both sides |
| `GET trust` | the trust inputs and their digests |

Reconciliation is the have/want of ADR 0020 and ADR 0021, made cheap by
mandatory parents (ADR 0004): a client sends the heads it holds per
ticket and receives every event not among their ancestors. The cursor of
`changes` is a server-side append sequence, which is a disposable index
(ADR 0013): a server that lost it answers "cursor unknown", and the
client falls back to comparing all heads.

Append is idempotent by id (ADR 0020). `submit` accepts a batch in any
order, appends events whose parents are present in the store or earlier
in the batch, and answers `present` for an id it already holds, so a
retry after a lost answer is harmless. Each event is judged on its own;
a refused event refuses its descendants in the batch, because their
parents are missing.

Ranked alternatives:

1. **Chosen: the replica behind `RemoteStore`, synced by object
   exchange.** The client derives from bytes it verified itself, so a
   hosted server cannot misstate a stage (part 4). Every verb keeps its
   code path, because the kernel never learns which backend is
   underneath (ADR 0020). Offline work falls out of it (part 6).
2. **`RemoteStore` as the EventStore protocol over HTTP, one call per
   method.** `tik ls` on the metio store would make one `events` request
   per ticket, 1,366 on the store copy ADR 0048 measured, and the trust
   files, definitions, blobs and caches that verbs open under `(root)`
   have no protocol method at all. Declined.
3. **A higher-level API only (`prepare`/`submit` and server-rendered
   lenses).** It is what ADR 0038 gives agents without a replica, and it
   stays for MCP and browsers. As the only mode it makes every reader
   trust the server's derivation. Declined as the CLI's default.

The envelope that frames the objects is an open choice (choice 3).

### 3. Signing and the server's authority

**Signing stays on the client (ADR 0038). For every event it stores, the
server checks, in this order, and refuses on the first failure:**

1. the bytes parse, re-emit canonically to the same bytes, carry a
   format version the server implements (`tik.canonical/hash-spec`),
   and hash to the id the client named;
2. every parent is present (ADR 0004), and a non-root event has
   parents;
3. every signature the store's policy requires verifies against
   `actors`, `pq-signers` or a binding that holds (ADR 0023, ADR 0026,
   ADR 0036), as the event's actor;
4. that actor is the actor the connection's assertion proved (part 5);
5. the store's write policy admits the event for that actor.

A sidecar is stored only when it verifies against the stored bytes of
its event for a key granted to the event's actor, and its name carries
that key's fingerprint. An existing sidecar is never replaced: the same
bytes answer `present`, other bytes are refused. The file store
(`write-atomically!` in `put-sidecar!`, `src/tik/store/file.clj`) and the
SQLite store (`INSERT OR REPLACE`, `src/tik/store/sqlite.clj`) overwrite a
sidecar today, which is harmless while only the store's owner writes and
lets one tenant's actor replace another actor's signature on a shared
server.

The write policy is store and transport policy, which ADR 0011 places
outside derivation: it decides who may append at all and never which
appended events count. It has three classes of actor:

- **gated** actors may append an event only when the frontier, derived
  by the server from its own copy at the moment of the request, admits
  it for that actor: `agent-admissible` (`cli/tik/agent.clj:19`) and the
  same `next-lens/admissible?` the inbox uses;
- **pipeline** actors (bridges, and the probe runner) may append the
  facts their pipeline declares, because a probe's output comes from a
  command the server cannot rerun and the probe path does not consult
  the frontier today (`probe-ticket!`, `cli/tik/storeops.clj:689`, writes
  through `append!*`, `cli/tik/cli_core.clj:479`);
- **open** actors (people) may append any well-formed event they
  signed, as `tik set` does locally today.

The frontier the gate reads is derived, so it is a snapshot. A gated
event the server admitted can still derive as not counting, for example
when a concurrent event makes its fact `:conflicted`; a gated event the
server refused may have been admissible against heads the client had
not yet pulled, and the client retries after a pull. In every case the
stage comes from derivation over the stored set, and the gate only keeps
an agent from appending what its inbox would not offer. A server-side
gate is stronger than today's local one: locally the `claude` key can
sign `tik set` as well as `tik agent set`, and only the agent's
instructions keep it on the gated surface.

Ranked alternatives:

1. **Chosen: verify everything, gate the gated actors, never sign.**
2. **Gate every write by the frontier.** Probes, bridges, `tik new`,
   definition publication and the maintainer's own `tik set` do not go
   through the frontier today, so every one of them would be refused.
   Declined.
3. **Verify signatures only, no gate.** Any registered agent key could
   append any fact; the record would show it, and ADR 0011 would derive
   it as failing its guard, but an agent could flood tickets with facts
   its role does not hold (PLAN §18, fact spam). Declined.
4. **Append everything well-formed and leave signatures to a later
   `tik verify`, as `tik import` does (`cmd-import`,
   `cli/tik/audit.clj:135`).** On a shared server that lets anyone with
   a connection append unsigned events. Declined.

### 4. Reads and the trusted-server fast path

**By default the CLI derives from its replica after pulling, so a hosted
server cannot misstate a stage. It verifies what it pulls (part 3, steps
1 to 3) against trust inputs it pinned, and refuses a pull whose trust
inputs differ from the pin until the user accepts the change.**

- **Trust pins.** `tik clone` shows the store's actors, register
  authorities and signature policy, and writes their digests to
  `remote.edn` once the user confirms. A later change of `actors` or
  `pq-signers` stops the pull with both digests until
  `tik remote trust --accept` records the new ones. Once ADR 0039's
  register exists, the pin names the register's root keys, and a
  register edit signed by them moves the trust base without asking.
  Without pins, a server that serves its own `actors` file could add a
  key for any actor and forge events that verify; the pin is what makes
  client-side derivation worth more than the server's word. The
  client computes every digest over the bytes it receives; a digest
  the server states is checked against them, never believed.
- **Rollback.** The replica only grows. A pull whose heads for a ticket
  are not a superset of the heads the replica holds is refused as a
  rollback, so a server cannot take back an event a client has seen.
- **Withholding remains possible.** A server can hide an event that a
  client has never seen, such as a dispute or a retraction, and the
  client derives from the subset. Two clients that compare heads, or a
  witness countersignature over a head (`tik witness`), expose it after
  the fact; nothing in this design prevents it. Whether the server
  should sign the heads it serves is open choice 4.

**The fast path is an explicit opt-in:** `:trust-server-derivation true`
in `remote.edn`, or `--trust-server` on one call. The CLI then asks the
server for derived rows (`/tickets.edn`, `/explain/<id>.edn`, the warm
derivation cache of ADR 0048 and metio/tik#208) instead of deriving
itself. It weakens exactly one thing: the stage it shows is whatever the
server says. Every command that acts on a stage refuses the fast path,
by name: `tik agent set`, `tik probe`, `tik review`, `tik sign`,
`tik verify` and the scripts that gate merges and applies on a stage
(`tik-merge`, `tik-infra`, `tik-review`) derive locally whatever the
setting says. The fast path is for boards, dashboards and thin clients.

### 5. Authentication, TLS and limits

**Every request carries the short-lived signed assertion of ADR 0038
point 4, verified against the actors of the store the path names.** An
actor named `claude` in two stores is two actors with two keys, so an
assertion verifies only in the store whose `actors` grants its key.

- The assertion keeps ADR 0038's namespace `tik-mcp-auth`, origin
  binding, 15-minute validity and 60-second skew for the sync API as
  well as `/mcp`; one helper (`headersHelper` for Claude Code, the CLI's
  own signer otherwise) serves both. Open choice 8 asks whether the sync
  API gets a namespace of its own.
- **Browsers** sign in with a passkey (ADR 0047). The session selects an
  actor for reads. A browser write is signed in the browser with a key
  bound to the actor, as ADR 0047 proposes for its write path, and goes
  through `submit` like any other.
- **Static tokens** (the per-store token files of ADR 0041) stay for
  loopback servers and are refused by a server that listens on any
  other address.
- **TLS** is required off loopback, at TLS 1.2 or later. A hosted
  deployment terminates TLS at a reverse proxy or ingress in front of
  `tik-server`; whether http-kit should terminate TLS itself is
  unverified.
- **Limits** apply before the expensive work. Per source address: a
  request rate before authentication. Per actor: requests, events per
  `submit` and bytes per minute. Per event: 1 MiB, the bound `tik.api`
  and the MCP server already read within (`max-message-bytes`,
  `cli/tik/mcp.clj`). Per store: a blob quota. Signature checks run
  in process through the reader `tik.api` uses (ADR 0044), so a
  submit costs no `ssh-keygen` process per event.
- **Reads** of a hosted store require an assertion or a session, so a
  tenant's board is private to the actors its store registers. A
  loopback server answers reads as today.

### 6. Offline work and a local replica

**A client works offline against its replica. Writes are signed and
kept in an outbox beside the replica; `tik sync` (and every write when
online) submits them. Two writers can never conflict in storage,
because the store is a grow-only set and every event is named by its
content (ADR 0020, ADR 0021): whatever arrives, the union holds both.**

- An event made offline names as parents the heads the replica held,
  which ADR 0004 calls the honest record of what its author knew.
- Contention between facts resolves in derivation (`:conflicted`), the
  same way it does for two agents writing a git-backed store today.
- Until the server stores it, an outbox event derives locally as
  pending: lenses show its effect marked provisional, and commands that
  gate on a stage (part 4) do not count it.
- **What can go stale.** A gated write the local frontier admitted
  offline may be refused on submit, because the frontier moved while the
  client was away, the actor's role changed, or its key was revoked. A
  refused event moves to `refused/` in the replica with the server's
  reason and never enters the replica's set; its descendants follow it,
  since their parents are absent. The client is told on the next sync
  and may make a new event against the current heads.
- Claimed time stays claimed. An event signed offline carries the
  `:event/at` its author claimed, and a process that needs witnessed
  time requires a witness, as it does now.

### 7. Storage behind the server

**The server stores through the EventStore protocol, and every backend
passes the same contract tests: exact bytes round-trip (ADR 0007,
ADR 0020), append and sidecar writes idempotent by name, nothing ever
deleted except blobs (ADR 0017), events returned unordered.** The
protocol needs three changes first, which this record proposes as the
first step of the rollout:

- `has-event?` takes the ticket id as well as the event id. It takes
  only the event id today, and the file store answers it by walking
  every ticket directory (`has-event?` in `src/tik/store/file.clj`); an
  object store would need a global index for the same question. Every
  caller in a sync knows the ticket.
- `put-sidecar!` becomes add-only, as part 3 requires.
- Definitions, trust inputs and blobs get seams of their own beside
  EventStore. They live as files under the store root on every backend
  today ("Blobs and the actors registry stay filesystem-side",
  `the-store`, `cli/tik/cli_core.clj`), which a server without a local
  filesystem per store cannot offer.

The backends:

| Backend | Shape | Fits |
|---|---|---|
| file | today's tree, `sha256sum(file) = filename` | a local server; a store an auditor reads with coreutils |
| SQLite | today's `events(id, ticket, bytes)` and `sidecars` tables | a single-node server, a replica |
| PostgreSQL | the SQLite schema with `bytea`, an index on `ticket`, one database or schema per tenant | a hosted server with several stateless replicas sharing one database (ADR 0021 needs no coordination, since appends are idempotent inserts) |
| object store (S3 API) | one object per event at `<ticket>/<id>`, written with a conditional put that refuses to overwrite, sidecars beside it, settled tickets packed with `tik pack`'s format | hosted storage without a database; per-ticket reads list one prefix |

A backend must not keep parsed columns that it re-serialises on read
(ADR 0020); every one stores the bytes it was given.

**Git becomes an export and backup.** A server writes the file layout
of each store it exports into a git checkout of its own and commits and
pushes it to a git remote under the lock of ADR 0049
(`tik.bridge-commit`), on a schedule and shortly after each write. The
store itself may have any backend: the export writes the event files,
their signature and witness sidecars, the blobs and the archived
definitions the checkout lacks, with the bytes `tik export` writes, and
commits only files the store holds with the same bytes. Git as the live
backend of a server is declined: every write would wait on one flock
and a push, which serialises writers behind a lock, and a hosted server
would carry a git client and credentials in the listening process. A
file store may still be exported from its own checkout, which the
export then commits in place.

### 8. Tenancy for a hosted offering and the cloud-portal

**Each tenant is one store with its own actors, keys, register,
definitions and storage namespace, served at `/s/<store>/` (ADR 0041).
The server holds no tenant's signing key, and a tenant leaves with a
verifiable copy of everything.**

- **Isolation.** Storage is separated per tenant: one SQLite file, one
  PostgreSQL database or schema, or one object-store prefix with
  credentials that reach only it. The derivation cache is keyed per store
  root (ADR 0041 point 8). No endpoint answers across stores.
- **Keys and actors.** The tenant registers its own actors. The hosted
  service has no actor in a tenant's store unless the tenant registers
  one.
- **Pipelines.** Bridges sign as actors of the tenant (ADR 0042). A
  hosted bridge needs a key in the service, which is custody. Open
  choice 5 decides whether hosted bridges exist at all.
- **Export.** `tik clone` gives a tenant a complete replica at any time,
  and `tik export` turns any replica into a file store whose events,
  sidecars, definitions and trust files verify with coreutils and
  `tik verify`. The git export of part 7 can push to a remote the tenant
  owns. A tenant who leaves takes the store and loses nothing the
  service held.
- **The cloud-portal** provisions a tenant by creating a store, its
  first `actors` lines and, once ADR 0039 lands, its register genesis,
  signed by the tenant's own keys. The portal's own requests can then
  be tickets in a portal store, each request a process and the portal UI
  a lens over explain (kajero a7704797). Billing and quotas belong to
  the portal and the hosting layer; the server enforces the limits of
  part 5.

### 9. Migration for metio

**metio moves in three phases. Each phase ends on a check, and the
git-pushed store remains the backup until the last one ends.**

1. **A local server on the metio host.** `tik-server` serves the metio
   store on loopback from a SQLite store: the server's store root holds
   `tik.db` beside the store's trust files, definitions and blobs, made
   once from a copy of today's checkout with `tik store migrate --to
   sqlite`. The checkout (`~/git/github.com/metio/.tik`) is no longer
   served; it becomes the export target and the backup. Agents use
   replicas cloned from `http://127.0.0.1:7777/s/metio` and stop
   writing the checkout. The server's export job writes the store's new
   files into the checkout and commits and pushes them to
   `metio/tik-store`, which replaces the per-agent `flock`, `git add
   tickets/<id>*`, rebase and push. Serving SQLite from the first phase
   keeps git off every write, so no write waits on the checkout's lock,
   and phase 3 moves a store that already runs on a database. The
   scripts change:
   - `tik-claude` signs the connection assertion and runs `tik` against
     the replica; its key handling stays as ADR 0038 describes;
   - `tik-merge`, `tik-infra` and `tik-pr` read stages by local
     derivation after a pull, which they do by running `tik`, so their
     logic stays;
   - `tik-review` signs with the maintainer's key on the maintainer's
     machine and submits;
   - the bridges run as pipelines of the server, writing to the store
     directly as they do today, since they share the host.

   Exit: for seven days no event reaches the checkout except through
   the export job (checked from the commits' authors), `tik verify` on
   the checkout is clean, the checkout holds the same ticket files as
   `tik export` of a replica by `sha256sum`, and every refusal in the
   server's log names a reason an agent acted on.
2. **Trust and identity.** ADR 0039's register is implemented and the
   metio store has a register; replicas pin its root keys. ADR 0038's
   worker identities and roles are in use. Exit: a register edit signed
   by the maintainer reaches every replica without a manual
   `--accept`, and a forged `actors` line on the server is refused by a
   replica in a test.
3. **Hosted.** The store moves to a hosted server on SQLite or
   PostgreSQL, `remote.edn` changes its `:url`, and the git export keeps
   pushing to `metio/tik-store`. Exit: the hosted store and the export
   hold the same event set (`tik export` from a replica, compared by
   file names and `sha256sum`), and a replica clones, works offline and
   syncs back in the smoke test.

### 10. Placement in the module split and rollout

**The pieces sit in ADR 0048's modules as follows:**

- **core**: the admission check of part 3 (bytes, parents, signatures,
  actor, write policy), because the CLI runs it on its outbox before
  submitting and the server runs it before storing; the extended
  EventStore protocol and the new seams; `RemoteStore`'s replica
  logic, which is a store.
- **cli**: `tik clone`, `tik sync`, `tik remote trust`, the HTTP client
  and the outbox. The client is outbound, like the bridges.
- **server**: the `/s/<store>/v1/` endpoints, the limits, TLS
  configuration and the export job's schedule. ADR 0048 has the server
  start `tik` for every write; `submit` therefore runs a CLI verb,
  `tik admit <batch>`, as a child, so the gate is decided in one place.
  One child per batch keeps the cost at one process start per `submit`.

No server listens on a non-loopback address before ADR 0048's split
release, so the listening process no longer carries the bridges, mail
parsers and bundle importer.

The order, each step with its exit criterion:

1. **Store seam.** `has-event?` with a ticket id, add-only verified
   sidecars, the definition, trust-input and blob seams, contract tests
   run against the file and SQLite stores. Exit: both pass, and a test
   shows a second sidecar under an existing name refused.
2. **Admission.** `tik admit` with every refusal of part 3 and a
   negative test for each; `tik import` gains a `--verify` mode built on
   it. Exit: the tests, and the metio store's full history admitted
   without a refusal.
3. **ADR 0038's steps 2 and 3**: the assertion on every request,
   `prepare` and `submit`.
4. **The sync API and the CLI's remote mode**: `heads`, `want`,
   `changes`, `trust`, blobs, `tik clone`, `tik sync`, the outbox and
   the pins. Exit: two replicas that write while disconnected converge
   to the same event set after syncing (a property test in the style of
   `recur_mints_byte_identical_events_on_independent_stores`), a
   native smoke clones, writes, is refused and syncs, and `tik ls` on a
   replica of the metio store answers within the time it takes on the
   checkout.
5. **metio phase 1** (part 9).
6. **ADR 0039 and trust pins by register**, then metio phase 2.
7. **PostgreSQL and object-store backends**, each passing step 1's
   contract tests.
8. **Hosted**: TLS, limits, tenant provisioning, export to a tenant's
   git remote, then metio phase 3 and the cloud-portal.

## Context

### How the store is shared today

The metio store is a file store in a git repository. Each agent writes
event files into the checkout and commits only its own ticket's files
under `flock --timeout 120` on a lock in `.git`, then fetches, rebases
and pushes to the private `metio/tik-store`. Scripts take the same lock
(`tik-review` wraps its pull, commit and push in `flock`). A polling
bridge commits exactly the files it wrote under that lock and pushes
(ADR 0049). The union merge is conflict-free by construction, because
two writers only ever add differently named files (`tik.store.file`'s
docstring). The cost is a lock and a push per write, and a store whose
access control is whoever can push to the repository.

The server today is `tik serve` (`cli/tik/serve.clj`) and the
multi-store `tik backend` (ADR 0041), on loopback. It answers the board,
`/tickets.edn`, `/explain/<id>.edn` and the passkey ceremony
(`cli/tik/board_http.clj`), and with a token file MCP on `/mcp`, whose
writing tools run the CLI in process under one lock and sign with the
key the process holds (`cli/tik/mcp.clj`). ADR 0038 (accepted) removes
that key from the server and adds `prepare` and `submit`; ADR 0048
(accepted) splits the server into its own binary.

### What a remote store must preserve

- Derivation reads events, never derived state (ADR 0013), so a client
  that holds the events and the trust inputs needs nothing else from a
  server to know a stage.
- Every operation stays correct on replicas that share nothing and only
  union their event sets (ADR 0021). A remote store adds a
  well-connected replica, which ADR 0020 already calls a server.
- Authorship is the signature and authority is derived (ADR 0010). A
  server that signs would make a signature prove only that the server
  agreed, which ADR 0038 rules out.
- The log holds every well-formed claim, and who may append at all is
  store policy (ADR 0011). The write policy of part 3 is that policy.

### Related notes in the notebook

kajero entries this record builds on: the replica exchange idea
7d632834 (one shared backend or replica gossip), the multi-store gateway
idea cf765422, the cloud-portal idea a7704797, ADR 0038's idea
28cbbb03, ADR 0041's record e6ca4057, ADR 0042's record f02b0c0f,
ADR 0047's record bdb33042, ADR 0040's record 844df082 and the
horizontal scaling idea 94153ff5.

## Resolved choices

The maintainer took the recommendation of each choice on 2026-12-03;
the alternatives stay recorded as rejected.

1. **How a remote store is named.** Decided: a replica directory
   with `remote.edn`, plus a URL in `TIK_ROOT` as shorthand (part 1).
   The alternative is the directory form only, which keeps one way to
   do it at the cost of a clone step in every script.
2. **Who is gated.** Decided: the class of each actor comes from the
   role register once ADR 0039 lands: actors it declares human are open,
   pipeline actors name the fact paths they write, every other actor is
   gated. Until then, a `write-policy.edn` in the store, edited by the
   maintainer. The alternative, gating every actor not in a fixed list,
   breaks probes and bridges (part 3).
3. **The envelope on the wire.** Decided: CBOR (RFC 8949), whose
   byte strings carry exact bytes without base64; ADR 0048 plans to move
   tik's CBOR parser into core. Alternatives: the evidence bundle's tar
   format (ADR 0025), already parsed defensively by `tik.bundle`, which
   suits a clone better than an incremental pull; or JSON with base64,
   a third larger.
4. **Signed heads.** Decided: no server key; withholding is exposed
   by witnesses and by clients comparing heads (part 4). The
   alternative, a server key that signs the heads it serves in the
   manner of a transparency log, would make withholding provable from
   one response, at the price of the first key a server holds since
   ADR 0038.
5. **Hosted bridges.** Decided: none in the first hosted release;
   tenants run bridges on their own machines as clients. Later, if
   wanted, a per-tenant pipeline actor whose key the service holds,
   limited by the write policy to its declared facts and named as
   custody in the tenant's terms.
6. **Freshness.** Decided: pull when the last pull is older than two
   seconds, and always before a command that acts on a stage. The
   alternative, a pull before every read, costs a round trip per
   command.
7. **Reads of a hosted store.** Decided: authenticated, as part 5
   says. A loopback board answers every request that passes its
   loopback guard (`loopback-guard`, `cli/tik/serve.clj`); a hosted
   tenant expects privacy.
8. **The assertion's namespace.** Decided: keep `tik-mcp-auth` for
   the sync API, since it authenticates a connection to the same server.
   The alternative is a namespace per API, which only matters if an
   assertion for one API should not open the other.
9. **Git for a hosted store.** Decided: export and backup only
   (part 7). The alternative keeps git as the live backend, which ties
   every write to a lock and a push.

## Unverified

- Whether http-kit can terminate TLS itself; part 5 assumes a proxy.
- Whether every S3-compatible store a tenant might use supports a
  conditional put that refuses to overwrite. AWS S3 offers one
  (`If-None-Match: *`), from memory and not re-checked for this record;
  other implementations were not checked.
- Whether core's CBOR code (in `tik.webauthn` on cd406e4b) can encode as
  well as decode.
- Whether SSHSIG Ed25519 signatures are byte-identical across repeated
  signing of the same bytes, which decides whether a retried sidecar
  arrives as `present` or as a refused different sidecar under the same
  name. ML-DSA-65 in hedged mode is randomised, so a retried `.pqsig.`
  sidecar may differ either way; part 3 keeps the first.
- Whether the facts `bridge github` and the probe runner write would
  pass the frontier gate; they do not consult it today, which is why
  part 3 gives them a class of their own.
- How long a first clone and a quiet sync of the metio store take; no
  measurement was made for this record.

## Consequences

- The CLI keeps one code path for every verb; a remote store is a
  replica plus a sync step.
- The server gains verification and a write policy on every append,
  which a local store has never had, and agents can no longer step off
  the gated surface by calling `tik set`.
- The EventStore protocol changes in two methods and gains seams for
  definitions, trust inputs and blobs; every backend runs one contract
  suite.
- Store commits by agents end with metio phase 1, and the
  `metio/tik-store` repository becomes an export the server writes.
- Withholding by a hosted server remains detectable only after the
  fact, unless open choice 4 is taken the other way.
