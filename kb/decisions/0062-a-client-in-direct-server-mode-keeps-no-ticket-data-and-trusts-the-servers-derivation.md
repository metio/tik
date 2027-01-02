---
type: decision
status: accepted
date: 2026-12-18
title: A client in direct server mode keeps no ticket data, asks a trusted tik server for every read and derivation, and still signs every event it writes with its own key
supersedes: null
---

# ADR 0062: A client in direct server mode keeps no ticket data and trusts the server's derivation

## Decision

Proposed on 2026-12-18 under ticket c7dc869e of the metio store and
accepted by the maintainer on 2026-12-20. It records the maintainer's
decision of 2026-12-18 (kajero 8c5817ff): the tik server on the Mac mini is the only
store of the metio organisation, and every host of the home network
talks to it directly, with no local replica and no sync, because the
server runs on the maintainer's own hardware, network and account. It
adds a second client mode beside ADR 0050's verified replica and keeps
that replica as the default for every other organisation, which the
research of ticket 204d4809 (kajero 196e95ea) left as an organisation's
choice. It was written against tik origin/main 1271767. Each choice
names the alternatives, ranked by security first, then extensibility
and re-use, then performance; what this record could not check is
listed under "Unverified".

**A store entry in `stores.edn` may say `:mode :direct`. A client in
that mode keeps no events, sidecars, definitions, outbox, heads or
derivation cache of the store on disk. Every verb is one or a few
authenticated requests to the server: reads and lenses return the
server's derivation, and a write is composed by the server
(`prepare`), checked against the caller's intent and signed on the
client with the actor's own key, then admitted by the server
(`submit`) through the same gate a replica's submit passes. The server
never signs for an actor. When the server cannot be reached, every verb
fails with a refusal that names the server, and nothing is queued. The
git repository `metio/tik-store` becomes the server's export and
backup, which nobody writes and no client reads.**

### 1. Naming the server and choosing the mode

**Direct mode is a property of one store entry in the host's store
registry (`tik.store-registry`), chosen by whoever writes that file:**

```clojure
{:stores
 {:metio {:url "https://mini.home.arpa:7443/s/metio"
          :mode :direct
          :org "metio"
          :actor "seb"
          :key {:command ["pasejo" "secret" "show" "tik/metio/seb"]}}}}
```

- `:url` keeps its meaning: the server and the store path `/s/<store>`
  of ADR 0041, and the origin every connection assertion names. Off
  loopback it must be `https`, which ADR 0057 requires of the listener
  and ADR 0050 part 1 of the client. The host name above is a
  placeholder; the mini's name on the home network is unverified.
- `:mode` is `:replica` (the default, ADR 0050) or `:direct`. An entry
  without `:mode` behaves as today, so no host changes mode by
  upgrading tik.
- `tik --store metio` and `TIK_STORE=metio` select the entry as they do
  now (`selected-name`, `cli/tik/store_registry.clj`). `TIK_ROOT` set
  to a URL keeps naming a replica; direct mode is reachable only through
  a registry entry, so the mode a script runs in is written down in one
  reviewable file and never inferred from the shape of a variable.
- `TIK_ROOT` set to a directory, and the upward directory walk, still
  open a local store. A host in direct mode that also holds a checkout
  of the git export must not run `tik` inside it: the walk would find
  `tickets/` there and act on a stale copy. Section 6 removes those
  checkouts from the hosts that work tickets.

Ranked alternatives:

1. **Chosen: `:mode :direct` on a registry entry.** The choice sits in a
   file the user controls, beside the actor and key it applies to, and
   one host can keep a replica of one store and talk directly to
   another.
2. **A server-published policy that tells clients which mode to run**,
   the `storage-policy.edn` the research proposed (kajero 9be6b52c).
   It is what an organisation needs once it must bound what its
   members' devices hold. metio has one maintainer who writes every
   registry, so the policy adds a trust input and a migration path
   without a reader who needs it. Deferred to the record that makes
   client storage configurable for other organisations; the mode name
   `:direct` is the `none` mode of that research, so the two compose.
3. **A URL scheme of its own (`tik+direct://…`) in `TIK_ROOT`.** It
   keeps scripts that set only `TIK_ROOT` working, but a mode hidden in
   a URL is easy to change by accident and has nowhere to keep the key
   and actor. Declined.

### 2. Authentication and signing

**Every request carries the connection assertion of ADR 0038
(`tik.mcp-auth`), signed by the actor's key on the client and verified
by the server against the store's actors, exactly as the sync API
checks it today (`cli/tik/sync_server.clj`). Every event and sidecar is
signed on the client with the actor's key, as ADR 0055 requires, and the
server stores only what passes the admission of ADR 0050 part 3
(`tik.admit`). The server holds no key that any actor's events verify
under.**

- The key spec of the registry entry signs both the assertion and the
  events, as it does for a replica today. Once ADR 0059 is accepted, an
  agent session signs both with its delegated short-lived key instead,
  and nothing in this record changes.
- Reads are authenticated too. ADR 0057 answers nothing off loopback
  without an assertion or a passkey session, and in direct mode every
  board, inbox and explanation a host shows comes through that door.
- The server derives what an actor may do from that actor's identity
  only. `next` and `agent actions` answer for the actor the assertion
  proved, never for an actor named in the request, so one actor cannot
  read another's inbox through the API by naming it.
- Trusting the server means trusting what it reads, derives and
  serves. It never means letting it act for an actor: a stolen or
  compromised server can misstate a stage, but every event it could add
  on its own would fail signature verification wherever the store is
  verified, including the git export (section 7).

Ranked alternatives:

1. **Chosen: the client signs, the server verifies and gates.** It is
   ADR 0038 and ADR 0050 part 3 unchanged.
2. **The server signs on the caller's behalf after authenticating it**,
   as the MCP server did before ADR 0038. Every signature would prove
   only that the server agreed; it is the custody ADR 0038 removed.
   Declined.
   A probe a client asks the server for (ADR 0072, 2027-01-02) is no
   case of it: the client passes no content, and the signer is the
   delegate of a pipeline of the backend.
3. **The verb runs on the server over SSH (`ssh mini tik …`).** It is
   the least code, but the actor's key would have to be on the mini or
   reachable from it; SSH agent forwarding cannot carry the composite
   ML-DSA-87 key of ADR 0055. Declined.

### 3. How every verb maps onto the server

**A direct-mode verb calls the server's API at the level of the verb, so
each command costs one request, or two for a write. The client opens no
EventStore at all: the verbs that read `(root)` today (45 call sites at
cd406e4b, counted in ADR 0050 part 1) take a separate direct-mode path
in porcelain, `tik.direct`, and the kernel is not touched.**

The table names the endpoint each verb uses below `/s/<store>/v1/`.
**New** marks an endpoint the server must add; the rest exist on 1271767
(`cli/tik/sync_server.clj`).

| Verb | Request | What the client gets or sends |
|---|---|---|
| `ls`, `ls --where …`, `board` | **new** `GET tickets?where=<selector>&all=<bool>` | the derived rows of `tik ls --edn`, filtered on the server |
| `next` | **new** `GET next` | the caller's inbox, derived for the proven actor |
| `status <id>`, `explain <id>` | **new** `GET status/<id>`, `GET explain/<id>` | the EDN `tik status` and `tik explain --edn` print |
| `log <id>` | **new** `GET log/<id>` | the evidence timeline of the evolve fold, rendered on the client |
| `show <process> [<id>]` | `GET definitions`, and `GET status/<id>` with an id | the definition drawn on the client, with the ticket's reached stages over it |
| `dispatch plan`, `dispatch why`, `dispatch policy` | `POST dispatch`, `POST dispatch/check`; a write goes through `prepare` and `submit` | the answer derived for a role, and the check of a policy record before it is signed (ADR 0069). The other subcommands of `dispatch` read no store |
| `agent actions <id>` | **new** `GET actions/<id>` | the frontier for the proven actor |
| `set`, `agent set`, `attest`, `agent attest`, `comment`, `attach` | **new** `POST prepare`, then `POST submit` | the event bytes to sign; then the event and its sidecars; a blob goes first through `PUT blob/<ticket>/<hash>` |
| `new <process>` | **new** `POST prepare` with `:create`, then `POST submit` | as above, the create event pinning a published definition (ADR 0054) |
| `probe <id>` | `GET status/<id>` and `GET definitions`, then `prepare`/`submit` per changed fact | the probe command runs on the client, in the client's checkout of the ticket's repository. Amended on 2026-12-29 under ticket a01ddb50-c6e5-4d4e-8b0b-3ee1e49af9e1 of the metio store: or in a scratch directory when the definition says `:probe-cwd :scratch`, and the probe is told the registry entry the client acts through (ADR 0067). Amended on 2027-01-02 by ADR 0072: `probe <id> --server` sends `POST probe/<id>` and polls `GET probe/<id>`, and the probe runs on the server as its pipeline's delegate |
| `review` | **new** `POST review` for the list; to sign, `POST want` of the listed tickets, `GET trust` and `GET definitions`, then `POST submit` and `PUT definitions/<hash>` | the whole list, drawn by the server; the listed tickets, planned again on the client and signed only when each plan is the one shown (section 8). *Amended by ADR 0070:* right before the submit a second `POST want` names the heads of the tickets written to, and nothing is sent when one moved. Amended on 2027-01-02 under ticket 5370114b-061b-4005-b1fe-a18225cc7663 of the metio store: after the submit one more `POST want` names the signed tickets with the reviewer's own new events, and the tickets every ticket is judged by (the identity registries and the role register). The client derives each result from the checked answer, and prints nothing as published or approved before the server holds it |
| `sign` (the caller's own unsigned events) | **new** `GET unsigned?actor=self`, then `POST submit` of sidecars | the bytes of the caller's events missing a sidecar for this key |
| `witness <id>` | `POST want` with no heads, then `POST submit` of the witness sidecars | the ticket's bytes, verified in memory before countersigning (part 4) |
| `verify <id>` | `POST want` with no heads, `GET trust` | the ticket's bytes, verified in memory and discarded (part 4) |
| `verify` (whole store) | refused in direct mode | it is a job of the export host (section 7) |
| `reprocess <id> <hash>` | `POST want`, `GET trust`, `GET definitions`, then `POST submit` of the migrate and its signature | the dry run is derived on the client over the ticket and the archived definition; `--apply` submits the signed re-pin, which the admission gate judges (ADR 0054) |
| `rollout <process>` | `GET tickets` for the children and the parent, `POST want`, `GET trust`, `GET definitions`, then `POST submit` | Amended on 2027-01-01 under ticket aa3904f2-e052-4804-942c-a0c0e81c67a1 of the metio store: the client composes and signs the tickets, whose ids and instants follow from the period (ADR 0021), which `prepare` would stamp with the server's time. The population is the `populations.edn` of `GET definitions`; its `:command` and a definition's `:scope` run only as served probe scripts (ADR 0034) |
| `recur <process>` | `GET tickets` for the period's ticket, `POST want`, `GET trust`, `GET definitions`, then `POST submit` | as `rollout`, one ticket per period and no population. Amended on 2027-01-01 with it |
| `process sign`, `process publish` | `GET definitions`, then **new** `PUT definitions/<hash>` with the signature | the definition's bytes, signed on the client |
| `lint`, `test`, `sim`, `keys`, `help` | none | they read no store |
| `clone`, `sync`, `outbox`, `remote trust` | refused in direct mode | replica verbs, with nothing to act on |

What the server must add:

- **Derived reads** (`tickets`, `next`, `status`, `explain`, `log`,
  `actions`, `unsigned`). They render the same functions the CLI runs
  today, from the warm derivation cache of ADR 0052, behind the
  assertion. The board routes `/tickets.edn` and `/explain/<id>.edn` of
  `cli/tik/serve.clj` answer the same data without an assertion on
  loopback; they stay for the loopback board, and the API routes are new
  so that every direct-mode read is authenticated and limited by
  `tik.limits` as the sync API is.
- **Each derived answer names what it was derived from**: per ticket,
  the sorted head ids, the pinned definition's hash and the digest of
  the trust inputs. It costs a few hashes per row, and it gives
  `verify <id>` and a doubting reader a precise target: the same heads,
  fetched and derived locally, must give the same stage. It is a
  receipt, not authoritative state; a client never stores it.
- **A listing names what it left out.** A ticket the server could not
  derive for `tickets` is absent from the rows and listed under
  `skipped` as `{"ticket", "reason"}`, and the client prints each as
  `skipping <id>: <reason>` on stderr, the line a local listing prints.
  The field is `[]` when nothing was left out, so a client can tell that
  from a server that does not send it.
- **`prepare` for every write verb.** `tik prepare` composes gated
  intents only (`set` and `attest`, `cli/tik/submit.clj`); direct mode
  needs it for `new`, `comment`, `attach`, links and the open writes of
  people. The composition is the CLI's own: `prepare` runs the same
  functions `tik set` runs against a local store, with the server's
  current heads as parents.
- **`populations.edn` in `GET definitions`**, with its digest, for
  `rollout` (amended on 2027-01-01 under ticket
  aa3904f2-e052-4804-942c-a0c0e81c67a1 of the metio store). The server
  does not parse it. Every actor that can authenticate can read it, as it
  can read every definition and probe script, so it holds no secret.
- **`PUT definitions/<hash>`** for a definition and its publishing
  signature (ADR 0054), admitted only when the signature verifies for
  an actor the store registers.
- **A switch that turns the replica sync API off for a store**
  (`:sync-api false` in the backend's store entry). Once every metio host
  runs in direct mode, the server serves `heads`, `changes` and a
  whole-store `want` to nobody, so no stale replica can reappear. `want`
  of one ticket stays, for `verify` and `witness`.

The MCP tools need nothing new. The server's `/mcp` runs on the server
and already offers `tik_prepare` and `tik_submit` for clients that sign
for themselves (`cli/tik/mcp.clj`); a local `tik mcp` over a direct-mode
entry answers its reading tools from the derived-read API and its
writing tools through `prepare` and `submit`, never with a key it
holds for another actor.

Ranked alternatives:

1. **Chosen: one request per verb, against derived-read and
   prepare/submit endpoints.** It costs a round trip per command and no
   local state, and the server already holds every derivation warm.
2. **An ephemeral replica per command**: fetch, verify and derive in
   memory, then discard (the research's `ephemeral` mode, kajero
   fe865f47). For a per-ticket verb it costs one `want` of the ticket
   and of the identity-registry tickets, and it keeps the stage
   self-verified. For `ls`, `next` and `tik-merge`'s query it fetches
   the store, 277 MB for the metio replica on 2026-12-17 (kajero
   b07d3515). It also needs an in-memory EventStore, which does not
   exist: the SQLite store writes on a new connection per call and
   reads on others, so a `:memory:` database is empty on each, and definitions, trust inputs
   and blobs live as files beside it (the verifier's observation on
   kajero 9be6b52c). More secure for the stage verbs; declined as the
   rule because the maintainer's decision trusts the server's
   derivation, and kept for `verify` and `witness` (part 4).
3. **The EventStore protocol over HTTP, one request per method.**
   ADR 0050 part 2 declined it: one `events` request per ticket for
   `ls`, and no method for the trust files, definitions and caches that
   verbs open under `(root)`. Declined again.

### 4. Verbs whose meaning is verification

**`verify <id>` and `witness <id>` fetch the ticket's bytes, their
sidecars, its pinned definition and the identity-registry tickets into
memory, verify them as a replica's pull does (bytes, canonical form,
parents, signatures) and, for `witness`, derive locally before
countersigning the head. Nothing is written to disk.** A witness
countersignature claims that its signer saw and checked a head; signing
a head the server only described would make that claim false. `verify`
is how a person who doubts the server checks one ticket on demand,
against the receipt of section 3.

The trust inputs this check reads come from the same server, so it
catches corruption and server bugs, not a server that lies on purpose.
That is the threat the maintainer accepted. An organisation that does
not accept it keeps the replica of ADR 0050, whose pins are what make
local derivation worth more than the server's word.

This needs the in-memory store that alternative 2 of section 3 lacks,
scoped to one ticket: a map from event id to bytes behind the
EventStore protocol, with definitions and trust inputs held as values,
not files.

### 5. When the server cannot be reached

**Direct mode has no offline mode. A verb that cannot reach the server,
cannot authenticate or is answered with a malformed response exits 69
(`EX_UNAVAILABLE` of `sysexits.h`) and prints the server's URL and the
reason; a refusal by the server keeps exit 3 and the server's reason.
Nothing is queued, and no partly signed state is kept.**

- A write whose `submit` answer is lost is retried with the same bytes
  within the same command, a bounded number of times. A retry is
  harmless, because submit is idempotent by id and answers `present`
  for bytes it holds (ADR 0050 part 2). If every retry fails, the
  command exits 69 and says that the outcome is unknown; `tik status`
  shows whether the event landed. Running the command again composes a
  new event with new parents and a new `:event/at`, which asserts the
  same value again and derives as one fact (ADR 0011), so the worst
  outcome of a blind retry is a duplicate assertion in the log.
- `review` reads the signed tickets once after the submit, also when its
  answer was lost, and says per ticket what the server holds (amended on
  2027-01-02 under ticket 5370114b-061b-4005-b1fe-a18225cc7663 of the
  metio store). Its exit code is the first that applies: 69 when the
  submit got no answer or what became of a ticket is unknown, 3 when the
  server refused something, 1 when a ticket is not approved for another
  reason, such as a competing value, and 0 when every ticket is approved.
  69 goes before 3 because its reader has to look before acting.
- A command never falls back to a replica or a checkout it finds on
  disk. Today a replica that cannot pull warns "working offline from the
  replica" and reads stale data for every verb outside `stage-verbs`
  (`before-command!`, `cli/tik/remote.clj`); on the Mac mini on
  2026-12-18 `tik-claude-mini explain` for this ticket printed that
  warning after the server refused `v1/changes` with 401
  `:mcp-auth/unverified`, and went on to explain from the replica.
  Direct mode replaces the warning with a refusal.

Ranked alternatives:

1. **Chosen: fail closed with a distinct exit code.** No reader ever
   acts on data it was not served now, and a script can tell "the
   server said no" (3) from "the server was not there" (69).
2. **A local outbox for writes only**, submitted on the next command.
   It keeps work going through a restart of the server, but it is the
   state the maintainer decided to drop, and a queued gated write may
   be refused later against a moved frontier (ADR 0050 part 6), so the
   caller learns of the refusal after it moved on. Declined.
3. **Fall back to the git export for reads.** The export lags the
   server by its schedule and holds no derivation; a stale stage there
   looks like a real one. Declined.

### 6. The metio wrappers

**Every wrapper keeps its interface and loses its store handling: it
selects the `metio` registry entry, which is in direct mode, and runs
`tik` as before.** The wrappers on the Mac mini were read in
`~/.local/share/metio/bin` on 2026-12-18; those on prox15 were not read
for this record, and their changes are stated from their documented
behaviour (ADR 0050 part 9, the worker instructions).

| Wrapper | Today | In direct mode |
|---|---|---|
| `tik-claude`, `tik-claude-mini` | sign the assertion and run `tik` against the account's replica | run `tik --store metio`; key handling unchanged |
| `tik-store-commit` | commit `tickets/<id>` to the git checkout, or alias `tik-claude-mini sync` once the store is served | removed; every write is stored when its command returns. A transition alias exits 0 and says so |
| `tik-pr`, `tik-pr-mini` | `status <id>` and `agent set <id> pr.url=…` through the replica, then commit | the same two verbs in direct mode; no commit step |
| `tik-merge`, `tik-merge-mini` | `status`/`probe` of the ticket, and `ls --all --where "fact:krei.config.ref=… stage=:approved"` over the whole replica (`tik-merge-mini` line 200) | the same verbs; the `ls` query runs on the server through `GET tickets?where=…` |
| `tik-review` | pull, sign with the maintainer's key, commit and push under `flock` | `tik review` in direct mode on the maintainer's machine; no lock, no push |
| `tik-session`, `tik-mini` | start a worker session and keep its account's replica fresh | start the session; no replica to prepare |
| `tik-replica` | name the account's replica directory | removed |
| `tik probe` (supervisor, prox15) | run the probe in the ticket's repository and assert changed facts into the git checkout | the same probe, its facts sent through `prepare`/`submit` |
| bridges, export job | run as pipelines of the server on the mini (ADR 0050 part 9) | unchanged; they share the store's host and write to it directly |

The worker and supervisor instructions change with them: they stop
naming `tik-store-commit`, a replica or the git checkout, and the
runbooks under `kb/runbooks/` of `metio/tik-store` stay where they are,
read from a clone of that repository, until a separate decision moves
them.

### 7. The git store afterwards

**`metio/tik-store` is the server's export and backup, written only by
the export job (ADR 0049, ADR 0050 part 7) and read by nobody to work a
ticket. Its value is that it is verifiable with coreutils and
`tik verify` on a host other than the server, and that it restores the
store by union (ADR 0057).**

- A scheduled `tik verify` of a fresh clone of the export on prox15
  checks every event and signature the server holds against the
  committed `actors`. It is the one independent check of the server
  that direct mode keeps: a server that stores an event no actor signed,
  or a sidecar that does not verify, is found there within a schedule
  period. It does not find a misstated stage or a withheld event.
- A restore creates an empty store on a new server and imports the
  export with admission (`tik import --verify`, ADR 0050 rollout step 2),
  then the hosts' registry entries change their `:url`.
- Nobody commits to the repository by hand once the transition ends.
  Branch protection that admits only the export job's identity makes
  that checkable.

### 8. The security model

**The server is trusted for availability, for what it serves and for
every derivation a host acts on. It is not trusted to speak for an
actor.** Concretely:

| A compromised or faulty server can | It cannot |
|---|---|
| misstate any stage, inbox or frontier, and so make `tik-merge` merge or a worker act on a stage that does not hold | sign an event as any actor, since it holds no key |
| withhold an event, such as a dispute or a retraction, from every reader, and roll a ticket back, since no client remembers heads | make a forged event verify in the export or in `verify <id>` against the actors the export commits |
| refuse or delay writes | make a client sign bytes other than its intent: the client checks what `prepare` returned, as below |
| read everything stored in it | read an actor's key, which never leaves its host |
| show a false review list, leave a ticket out of it, or name one ready whose upstream is not | make the reviewer sign a row other than the one shown: the client plans each listed ticket again and refuses a difference |

The list of `tik review` is a derivation like any other, and a person
signs on what it shows. A faulty server can show a false list, leave a
ticket out of it, or name a ticket as ready whose upstream is not. It
cannot make the client sign a value, a stage or a definition other than
the one shown: after the reviewer's yes the client fetches the listed
tickets, checks them as a replica's pull does, plans each again and
compares title, process, stage, paths, values, heads and pinned
definition with the row it printed. Any difference signs nothing. A pin
carries a digest of the same row, so a list read by one command binds
what a later one signs, and `--yes` with a ticket pin that names no plan
is refused. Two things stay trusted: whether a ticket's upstreams are
settled, which only the holder of the whole store can judge, and the
`actors` file, which comes from the same server. The values a reviewer
passes as `k=v` reach the server with the request for the list, in its
body and unsigned, even when the reviewer then signs nothing.

What the client checks before it signs a prepared event: that the bytes
are canonical (`tik.canonical`), name the ticket, actor, type, fact path
and value the command was given, carry an `:event/at` within the
assertion's 60 seconds of the client's clock, and pin, for a create, the
definition the caller named. The parents it cannot check, and need not:
parents record what the author knew (ADR 0004), and a server that lies
about them only misdates that knowledge.

Ranked alternatives for the trust boundary:

1. **The replica of ADR 0050, verified against pinned trust inputs.**
   The most secure: a server can neither misstate a stage nor roll a
   ticket back undetected. Declined for metio by the maintainer's
   decision, with its cost recorded in kajero 8c5817ff: a 12-minute
   first clone (tickets 3309793d and 2010d72b), stale views, and every
   stage verb on every ticket blocked by one event the replica refused
   (ticket 08b4afef, live on the Mac mini on 2026-12-18, kajero
   03b4ccc6).
2. **Direct mode with a heads memo**: the client remembers, per ticket,
   the heads it was last shown and refuses an answer whose heads do not
   descend from them (kajero fe865f47 point 3). It detects rollback at a
   cost of about 0.2 MB of hashes for the metio store, an estimate not
   measured. It is local state a host must keep and share between its
   accounts, and it detects only what that host saw. Declined for now;
   it can be added later without changing the API, because the
   receipts of section 3 carry the heads.
3. **Chosen: direct mode as above**, with `verify <id>` on demand and
   `tik verify` of the export as the checks independent of the server.
4. **Direct mode that also lets the server sign.** Declined in section
   2.

The network between the hosts and the mini is the home network. ADR
0057 applies there unchanged: TLS terminated in tik-server, no route
answering without an assertion, no static token off loopback. A
connection assertion is a bearer credential for up to 15 minutes plus
60 seconds of skew (ADR 0057), so a host that is compromised can act as its actors for
that long after it loses its key; that is the same in both modes.

### 9. What does not change

- The kernel, the seven event types and the twelve guard operators. No
  verb derives differently; it derives somewhere else.
- No derived value becomes authoritative. The server's derived answers
  come from the warm cache of ADR 0052, which is a disposable index
  keyed on every input, and a receipt is a description of an answer,
  never an input to one.
- ADR 0021. The client holds nothing, so it coordinates with nothing.
  A write is still a content-addressed event, and two hosts that
  prepare against the same heads both submit and leave the union to
  derivation, as two replicas do. A future second server instance over
  one database still needs no leader.
- The replica mode of ADR 0050, which stays the default and the mode of
  every organisation that has not chosen otherwise.

### 10. Rollout

Implementation tickets follow once this record is accepted; each step
names its exit.

1. **Derived-read API** with receipts, behind the assertion and the
   limits. Exit: for every ticket of a copy of the metio store,
   `GET status/<id>` equals `tik status --edn` on the same store, and an
   unauthenticated request is answered 401.
2. **`prepare` for every write verb, `PUT definitions/<hash>`, and the
   client's check of prepared bytes.** Exit: a negative test per check
   (wrong ticket, actor, path, value, time, definition) refuses to sign,
   and a property test shows that a direct-mode write and the same write
   to a local store produce events that differ only in `:event/at` and
   parents.
3. **`:mode :direct` and `tik.direct`** for every verb of section 3,
   exit 69, the in-memory one-ticket store for `verify` and `witness`.
   Exit: the native smoke runs every verb of the table against a
   loopback server with no file under `$XDG_STATE_HOME/tik` afterwards,
   and a stopped server makes every verb exit 69.
4. **TLS on the mini** per ADR 0057, and the registry entries of every
   metio host switched to `:mode :direct`. Exit: the supervisor and a
   worker each complete a ticket from mint to merge with no replica on
   either host.
5. **Wrappers and instructions** of section 6, and `:sync-api false`
   for the metio store. Exit: no `tik-store-commit` call and no replica
   directory on any metio host for seven days.
6. **Export check** of section 7 on prox15. Exit: one scheduled run is
   clean, and a planted unsigned event in a test copy fails it.

## Context

### Where metio stands on 2026-12-18

The metio store is served by the tik server on the Mac mini on
loopback (`http://127.0.0.1:7777/s/metio` in the worker account's
`~/.config/tik/stores.edn`, read on 2026-12-18), with every agent
working through a replica (ADR 0050 phase 1). The research of ticket
3309793d measured a first clone of the metio store at about 12 minutes
and found that every stage verb pulls the whole store first, so one
ticket the replica refuses blocks every stage verb on every ticket
(kajero 03b4ccc6). The same day an inadmissible event stalled every
replica's sync (ticket 08b4afef). The research of ticket 204d4809 had
already shown that a client keeping no ticket data can serve every verb
if it accepts the server's derivation for reads (kajero fe865f47,
9be6b52c); its proposal was disputed only on the in-memory store, which
section 4 scopes to one ticket and lists as new code.

### Related records

ADR 0038 (no keys on the server, `prepare`/`submit`), ADR 0041 (one
backend, several stores), ADR 0050 (the replica client), ADR 0052 (the
warm derivation cache), ADR 0055 (composite signatures), ADR 0057 (TLS
off loopback) and, proposed, ADR 0059 (delegated session keys). kajero
entries: the maintainer's decision 8c5817ff, the client-storage
research 196e95ea with its findings fe865f47 and 9be6b52c, and the
clone research 159f9b8c with its verb table 03b4ccc6.

## Open choices

1. **Whether `tik-merge` verifies its ticket in memory before it
   merges.** Recommended: yes, with `verify <id>`'s path. A merge is the
   one action the store drives outside tik, and the check costs one
   `want` of one ticket. The alternative takes the server's stage, as
   every other verb does.
2. **The certificate of the mini's TLS listener**: a private CA whose
   root every host trusts, or one self-signed certificate pinned in each
   registry entry. Recommended: the private CA, because the JDK trust
   store and host-name check of `briko.http` then work unchanged.
3. **The exit code for an unreachable server.** Recommended: 69, so it
   does not collide with 3 (refused) and 75 (`tik-pr-mini`'s full
   repository).

## Unverified

- The wrappers on prox15 (`tik-claude`, `tik-merge`, `tik-pr`,
  `tik-review`, `tik-mini`, `tik-infra`) were not read; section 6
  describes their changes from their documented behaviour.
- The mini's host name and port on the home network, and whether a
  private CA exists there.
- The latency of one derived read from prox15 to the mini, and whether
  `next` over the warm cache answers fast enough for an interactive
  inbox. ADR 0052 measured the cache on one host only.
- Whether the derived-read rows and the receipts fit the 64 MiB body
  bound of ADR 0056 for `tickets?all=true` on the metio store.
- The heads memo size of section 8, alternative 2, which is an estimate.

## Consequences

- A metio host holds no ticket data, so a first use costs nothing, no
  view is stale, and one bad ticket blocks only the verbs that read it.
- Every verb on every host depends on the mini being up and reachable;
  an outage of the server is an outage of tik for metio.
- The server gains an authenticated derived-read API, `prepare` for
  every write, definition publication and a switch for the sync API.
  Organisations that keep replicas gain the same API for boards and
  thin clients, which is ADR 0050's `:trust-server-derivation` fast path
  served from endpoints that exist.
- A misstated stage or a withheld event by the mini goes undetected
  unless someone runs `verify <id>`; a forged event is found by the
  export check.
- `tik-store-commit`, `tik-replica` and the per-agent store commits
  end, and `metio/tik-store` changes only through the export job.
