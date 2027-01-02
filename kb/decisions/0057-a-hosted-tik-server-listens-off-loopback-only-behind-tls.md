---
type: decision
status: accepted
date: 2026-12-14
title: A hosted tik-server listens off loopback only on its own TLS listener, a tenant is provisioned from events it signed, each tenant is one SQLite store, backups restore by union, and nothing a tenant wrote reaches a log
supersedes: null
---

# ADR 0057: A hosted tik-server listens off loopback only behind TLS

## Decision

Proposed on 2026-12-14 under ticket 56b20fe1 of the metio store. Not
accepted and not implemented. It decides what ADR 0050 parts 5, 7 and 8
and step 8 of its rollout leave to the hosted release, and it was
written against tik origin/main da33280 and ADR 0056 as accepted on
branch `feat/jetty-http-front-end` (44e22a8, not merged when written).
Each choice names the alternatives, ranked by security first, then
extensibility and re-use, then performance; what this record could not
check is listed under "Unverified".

**A tik-server that listens on any address other than loopback does so
only through a TLS listener that Jetty terminates in the same process,
at TLS 1.2 or later, and refuses to start otherwise. Off loopback, no
route answers without a connection assertion or a passkey session, and
no static token opens anything. A reverse proxy may stand in front, but
it never carries a credential in plain text across a network and never
decides who a client is. A tenant is provisioned from a bundle of events
its own keys signed; the service creates the store's storage and admits
the bundle, and holds no key the tenant's store grants. Each tenant of
the first hosted release is one SQLite store in a directory of its own.
A backup is a snapshot of that directory, a restore is a union with the
tenant's git export and its replicas, and the logs and metrics carry
counts, durations, route templates and reason keywords, never a byte a
tenant wrote.**

### 1. Listening off loopback

**`tik-server serve` and `tik-server backend` accept a non-loopback
`--host` (or `:serve :host`) only together with a TLS configuration:
a PKCS#12 key store holding the certificate chain and its key, and the
file holding its password. Jetty's `SslContextFactory.Server` terminates
TLS in process on the connector of ADR 0056, offering TLS 1.3 and 1.2
with ECDHE key exchange and AEAD ciphers only. The server reloads the
key store when its file changes, so a certificate renewed outside the
process takes effect without a restart. A loopback listener stays plain
HTTP, as today.**

Amended on 2027-01-02 under ticket 04343590 of the metio store: the key
exchange is ECDHE or one of its ML-KEM hybrids. The listener sets its named
groups through `SSLParameters` on `SslContextFactory.Server` to the list
the native binaries offer as clients,
`SecP384r1MLKEM1024,X25519MLKEM768,x25519,secp384r1,secp256r1,secp521r1`.
A JSSE server takes the first key share of the client that it supports, so
the list decides which groups the listener accepts and not which one it
prefers.

- **Start-time refusals.** A non-loopback host without a key store, a
  key store that does not open, a certificate whose names do not cover
  the host of every `:mcp-origin` the listener serves, and an
  `:mcp-origin` with scheme `http` on a TLS listener refuse the whole
  server, in the fail-closed manner of ADR 0041 point 6. Today
  `tik-server serve` listens on 0.0.0.0 when it serves only the board
  (`cmd-serve`, `cli/tik/serve.clj`), and `:serve :host` of a backend
  accepts any string (`check`, `cli/tik/backend_stores.clj`). Both
  defaults become 127.0.0.1, so listening anywhere else is always a
  choice someone wrote down.
- **Every response over TLS** carries
  `Strict-Transport-Security: max-age=31536000`, beside the headers
  ADR 0047 already sets.
- **The client half.** A replica's `remote.edn` accepts `http` only to
  a loopback address, which ADR 0050 part 1 requires and origin/main
  does not yet enforce: `read-remote` (`cli/tik/remote.clj`) accepts
  any URL that `tik.mcp-auth/origin?` accepts, and that accepts `http`
  to any host. The client keeps the JDK's trust store and host-name
  check (`briko.http`, which builds a `java.net.http.HttpClient` with
  the system's `SSLContext` and follows no redirect).

Ranked alternatives:

1. **Chosen: TLS in Jetty on every non-loopback listener; a proxy in
   front only as below.** The connection assertion of ADR 0038 is a
   bearer credential for up to 15 minutes plus 60 seconds of skew
   (`max-validity`, `clock-skew`, `cli/tik/mcp_auth.clj`), and a
   passkey session is a cookie for eight hours (ADR 0047). Either one
   seen in plain text on any hop is a replayable login as that actor.
   Terminating TLS in the process that checks the credential means no
   hop carries one in plain text, whatever runs in front. It also keeps
   room for mutual TLS from a proxy and for client certificates later,
   which need the TLS session in the process that authorises.
2. **TLS at a reverse proxy or ingress, plain HTTP to tik-server.** It
   is what ADR 0050 part 5 assumed, before ADR 0056 made in-process TLS
   available. It is as safe as option 1 only while the hop from the
   proxy is loopback or a Unix socket on the same host. On a cluster,
   the hop from an ingress to a pod crosses the node network, where it
   carries every assertion in plain text unless a mesh encrypts it, and
   whether one does is outside tik's view. Declined as the rule; kept
   as the loopback case of the proxy rule below.
3. **Both, with the proxy re-encrypting to tik-server's TLS listener.**
   Allowed by option 1 and not required by it.

**A proxy in front** is allowed in two shapes: on the same host,
connecting to a loopback listener of tik-server, or anywhere,
connecting to tik-server's TLS listener and verifying its certificate.
It may add rate limits, connection limits and a web application
firewall of its own. It never authenticates on tik's behalf: the
assertion or session reaches tik-server and is checked there, against
the store the path names.

**Measured on the Mac mini** (Apple M6, 12 cores, JDK 25.0.4, Jetty
12.1.16 on the JVM, a P-256 ECDSA certificate) on 2026-12-14, with one
prototype serving a three-byte answer on a plain and a TLS connector of
the same Jetty server, on virtual threads, and eight client threads on
the same machine for 10 s per mode:

| Mode | Requests per second | p50 | p99 |
|---|---|---|---|
| plain, a new connection per request | 34 307 | 0.22 ms | 0.30 ms |
| TLS 1.2, a new connection per request | 19 272 | 0.39 ms | 0.56 ms |
| TLS 1.3, a new connection per request | 10 602 | 0.72 ms | 1.02 ms |
| plain, one connection per client | 124 159 | 0.06 ms | 0.11 ms |
| TLS 1.3, one connection per client | 120 347 | 0.06 ms | 0.10 ms |

The client's half of each handshake ran on the same cores, so the
server alone handles more. A replica keeps its connection between the
requests of one sync, where TLS cost 3 % of throughput in this run; a
full handshake costs about half a millisecond more than a plain
connect. Neither is a reason to move TLS out of the process. The proxy
side was not measured: no proxy is installed on the mini, and adding
one is a change to the toolchain, not to this record.

### 2. Credentials and proxy headers off loopback

**Off loopback, every route of every store answers 401 without a
connection assertion (ADR 0038) or a passkey session (ADR 0047), the
board, `/tickets.edn`, `/board.edn` and `/explain/` included. A static
token is refused at start, and the only proxy header tik reads is
`X-Forwarded-For`, from the addresses named in `:trusted-proxies`, for
the per-address bucket alone.**

- **Static tokens.** A listener that is not loopback refuses to start
  when any store it serves has `:mcp-token-file`, and `serve` refuses
  `--mcp-token-file` with a non-loopback `--host`. Today both start
  (`cmd-serve`; `check` and `token-of`, `cli/tik/backend_stores.clj`),
  so this is new. A token is one secret for one store, shared by every
  holder, and names no actor; ADR 0050 part 5 keeps it for loopback
  only.
- **Reads.** Today a board bound off loopback answers anyone
  (`loopback-guard`, `cli/tik/serve.clj`, judges only loopback
  listeners). ADR 0050 resolved choice 7 makes hosted reads
  authenticated; the board's routes check the assertion or the session
  before they derive anything, and a request without either is answered
  401 before its body is read, as ADR 0056 point 2 does for `/v1/` and
  `/mcp`.
- **Passkey sign-in off loopback.** ADR 0047 offers no sign-in off
  loopback, because its relying-party id is `localhost`. On a TLS
  listener the relying-party id becomes the host of the store's
  `:mcp-origin`, the expected origin that origin, and the session cookie
  gains `Secure` and the `__Host-` prefix, which requires `Path=/`, so
  the server's session table, not the cookie's path, ties a session to
  its store. A credential bound for `localhost` does not sign in to the
  hosted origin; the tenant binds one for it with `tik passkey bind`.
- **Which headers are trusted.** The origin a connection assertion must
  name is configured (`:mcp-origin`), never taken from `Host`,
  `X-Forwarded-Host` or `X-Forwarded-Proto`, which is how
  `tik.mcp-auth/check` already works: it compares the claimed origin to
  the configured one. The scheme is known from the connector. `Forwarded`
  (RFC 7239) is not read. `X-Forwarded-For` is read only when the
  peer's address is in `:trusted-proxies`, and the source is the
  rightmost address in it that is not a trusted proxy (`address-key`,
  `cli/tik/limits.clj`). A proxy listed there must overwrite or append
  to the header, never pass a client's own value through as the last
  entry. Nothing else uses the forwarded address: it selects a
  rate-limit bucket and is never logged (part 6).
- **Per-source limits behind a proxy.** The bucket of
  `:address/requests` is keyed by that source, IPv4 by address and IPv6
  by its /64, in one table for every store of the listener, as
  `tik.limits` does today. Behind a proxy that is not trusted, every
  client shares the proxy's bucket, which is safe and throttles
  everyone together; the start-up log names the trusted proxies so an
  operator sees which case holds. ADR 0056's per-connection limits
  (head size, idle timeout, data rate) apply to the proxy's
  connections, so a proxy in front takes over slow-client defence for
  its own clients, and the deployment's ticket checks that it does.

Ranked alternatives for the headers:

1. **Chosen: configured origin, `X-Forwarded-For` from listed proxies,
   rightmost untrusted address.**
2. **Trust `X-Forwarded-Proto` and `X-Forwarded-Host` to rebuild the
   origin.** Any client of an untrusted path could then choose the
   origin its assertion is checked against, which is what the origin
   binding exists to prevent. Declined.
3. **The PROXY protocol (v2) from the proxy.** It carries the source
   address in the connection instead of a header, so no client can
   forge it, and Jetty has a `ProxyConnectionFactory` for it. It is
   stronger than a header and needs every proxy in front to speak it.
   Left open (open choice 3).

### 3. Provisioning a tenant

**The cloud-portal provisions a tenant in two steps, and holds no key a
tenant's store grants. First it creates the store: a directory, an
empty SQLite store and an entry in the server's store registry
(`tik.store-registry`), through an administrative interface that is not
reachable from the tenant listener. Then the tenant's own CLI submits
the store's genesis: the role register's first events, signed by the
tenant's register authorities, which name the tenant's first actors and
their keys. The server admits the genesis through the admission gate of
ADR 0050 part 3, with the register's own signatures as the only trust
input, and from then on the store is a store like any other.**

- **Before any tenant is served,** `actors` moves into the signed
  register log, which the maintainer decided on 2026-12-13 for the time
  between metio phase 1 and phase 3 (kajero 0ecb64dd, answer 7). A
  hosted store whose actors were a file the service wrote could have a
  key added by the service, and a replica pins the register's root keys
  (ADR 0039 point 2, ADR 0050 part 4) precisely so that it does not
  have to believe the service. The first hosted release therefore
  serves no tenant whose trust base is a file.
- **The genesis is made on the tenant's machine.** `tik register init`
  runs against a local scratch store with the tenant's authority keys,
  under the signature policy of ADR 0055, and `tik clone` of the new
  hosted store pins the root fingerprints the tenant just generated, so
  the tenant compares nothing it did not make. The portal shows the
  command; it never runs it.
- **Until the genesis arrives,** the store answers every route 401,
  because no actor exists to authenticate. A one-time provisioning
  token, issued by the portal, valid for 24 hours and for one store,
  admits exactly one submit of a genesis to an empty store; it opens
  nothing else and expires on first use. It is the one static secret
  off loopback, and it can do nothing but create a store's trust root
  that the tenant then pins.
- **The service may hold:** the TLS key of its listeners; per tenant,
  the store's bytes, a deploy key that pushes to the tenant's export
  remote (part 5) and nothing broader; the portal's account, billing
  and quota records; the per-tenant limits (`tik.limits/Policy`, which
  `tik.limits` already resolves per store for this purpose). **It may
  not hold:** any key that the tenant's register or `actors` grants, a
  register root, a passkey's private key, or an actor in the tenant's
  store the tenant did not register (ADR 0050 part 8). Hosted bridges
  stay out of the first release (ADR 0050 resolved choice 5), so no
  pipeline key exists either.
- **The administrative interface** listens on loopback or a Unix
  socket of the server's host and takes its own assertion, signed by a
  portal key that `tik-server` pins in its configuration; it can
  create a store, set its limits, suspend it (every route 503) and
  remove it after export. It cannot append an event. The portal's own
  requests can be tickets in a portal store (ADR 0050 part 8, kajero
  a7704797), so who provisioned what is itself a signed record.

Ranked alternatives:

1. **Chosen: the portal creates storage, the tenant signs the genesis.**
2. **The portal generates the tenant's keys and hands them over.** The
   service would have held every key of every tenant at least once,
   which is the custody ADR 0038 rules out, and the tenant could never
   show that no copy remains. Declined.
3. **The portal writes the first `actors` lines from keys the tenant
   uploads.** The tenant's keys stay private, but the trust base is a
   file the service wrote and can change later without a signature,
   until a pin catches it. Declined, and superseded by answer 7 of
   kajero 0ecb64dd.

### 4. Storage for the first tenant release

**Each tenant is one SQLite store: a directory of its own holding
`tik.db` and, beside it, the trust inputs, archived definitions and
blobs that the SQLite backend keeps as files today (`sqlite-store`,
`src/tik/store/sqlite.clj`, which delegates `DefinitionStore`,
`TrustInputs` and `BlobStore` to `tik.store.file`). The directory is
owned by the server's user, mode `rwx------`, and no file is shared
between tenants. A backend enters the hosted release only by passing
`tik.store-contract-test`, which runs today against the file and SQLite
backends, and the convergence property of ADR 0050 rollout step 4.
PostgreSQL waits until one tenant outgrows one node; an object store
waits for its own ADR.**

Ranked alternatives:

1. **Chosen: SQLite per tenant.** Isolation is the filesystem's: the
   process opens one tenant's file per request context (ADR 0041 point
   1), and no credential or connection exists that reaches two tenants'
   rows. A backup and an export are a directory. The backend exists,
   ships its own native SQLite inside the binary
   (`org.xerial/sqlite-jdbc`, `deps.edn`), passes the contract tests,
   and serves the metio store in phase 1. Its limit is that a tenant's
   store lives on one node: several tik-server replicas of one tenant
   each need their own copy, reconciled by have/want, which ADR 0021
   allows and which no deployment has tried.
2. **PostgreSQL, one database per tenant.** It isolates as well as
   SQLite only if each tenant has its own role, and the server then
   holds every tenant's database credential, which reaches every
   tenant's rows from one process. It lets several stateless replicas
   share one tenant's store, which is the extensibility the hosted
   offering will want once a tenant needs more than one node. No
   PostgreSQL backend exists on origin/main (no driver in `deps.edn`);
   ADR 0050 rollout step 7 builds it, and it enters the hosted release
   by the same contract tests. Deferred, not declined.
3. **PostgreSQL with shared tables and a tenant column.** One missing
   `WHERE` exposes every tenant. Declined, as ADR 0050 part 8's
   "storage separated per tenant" already implies.
4. **An object store (S3 API).** Not needed while a tenant fits on one
   disk, and its conditional-put semantics vary by implementation
   (ADR 0050 "Unverified"). Left to its own ADR.

### 5. Backup, restore and export

**A backup is a consistent snapshot of a tenant's directory, taken with
SQLite's online backup and a copy of the files beside it, verified with
`tik verify` before it counts, and kept encrypted outside the server's
host. A restore copies a snapshot back and then takes the union of
everything the tenant's other copies hold: its git export and its
replicas. A store only grows and every event is named by its content
(ADR 0020, ADR 0021), so a restore never has to choose between two
versions; it can only lack events, and the union supplies them.**

- **Why the union matters.** A replica refuses a pull whose heads are
  not a superset of the heads it holds, as a rollback (ADR 0050 part 4).
  A server restored from a snapshot older than a replica's last pull is
  exactly that, and every such replica stops pulling until the server
  holds what the replica saw. The replica is right to stop; the fix is
  on the server. Restore therefore ends only after:
  1. the snapshot is in place and `tik verify` passes on it;
  2. the export job's import (`take-in!`, `cli/tik/store_export.clj`)
     brings in what the tenant's git remote holds, through
     `tik import --verify`;
  3. replicas offer the events the server lacks. Today a replica
     submits only its outbox (`push!`, `cli/tik/remote.clj`), so an
     event the server once stored and then lost is never offered
     again. The hosted release adds a reverse want: a replica that
     finds the server missing heads it holds submits those events, and
     the server admits them like any other submit.
- **The recovery point** is the interval of the export job for writes
  through the sync API: an MCP write nudges the export
  (`nudge!`, called from `cli/tik/mcp.clj`), and `/v1/submit` does
  not. The hosted release nudges on every stored submit, so the git
  export trails the store by the nudge delay, and the replicas cover the
  rest.
- **Export to a tenant's git remote** is the export job of ADR 0050
  part 7, one job per tenant, with a deploy key that the tenant grants
  push to one repository and nothing else. The job also imports what the
  remote gained (step 3 of its run), through the admission gate with no
  connection actor (`admit`, `cli/tik/admit.clj`: step 4 is skipped
  when nobody connected; signatures and the write policy still hold).
  For a hosted tenant that import counts against the store's
  `:submit/events` limit per run, so a remote cannot bypass the limits
  a replica meets.
- **A tenant who leaves** runs `tik clone` and `tik export`, or keeps
  the git export, and holds every event, sidecar, definition and trust
  input with the bytes the service held (ADR 0050 part 8). Removing the
  store afterwards is an act of the administrative interface; within a
  store nothing but blobs is ever deleted (ADR 0017).

Ranked alternatives:

1. **Chosen: snapshot plus union with the export and replicas.**
2. **The git export as the only backup.** It holds what it pushed and
   no more, and a tenant's remote is under the tenant's control, so the
   service cannot rely on it being there. Kept as one source of the
   union, not as the backup.
3. **Continuous replication of the SQLite file (a WAL shipper).** It
   lowers the recovery point to seconds, adds a component that reads
   every page a tenant writes, and is unnecessary while replicas hold
   what the server lacks. Left for a later release.

### 6. Observability that carries no tenant content

**Logs and metrics of a hosted tik-server name the store, the route
template, the status, durations, byte counts, limit names and refusal
reasons as keywords, and nothing a tenant wrote or chose. Actor names,
ticket ids, fact paths and values, titles, event bytes, credentials and
client addresses do not appear; where a line must tell actors or
sources apart, it carries a keyed pseudonym.**

- **The closed vocabulary.** One line per request:
  `{:at :store :route :status :ms :in-bytes :out-bytes :refusal}`,
  where `:route` is the template (`/s/<store>/v1/submit`,
  `/s/<store>/explain/<id>.edn`), never the path, and `:refusal` a
  keyword such as `:limit/actor-requests` or `:mcp-auth/expired`. The
  store name is the operator's own identifier, chosen by the portal,
  and so may appear.
- **Pseudonyms.** Where a refusal must tell actors or sources apart, the
  line carries an HMAC-SHA-256 of the actor name or the bucket key under
  a key per store and month, held by the server and never logged, cut
  to 64 bits. It correlates within a month and a store and names no
  one, which is ADR 0043's keyed pseudonym applied to logs.
- **What changes.** Today `tik.limits/refusal` prints the actor name and
  store (`who`) on stderr; the backend prints each store's root and
  actor at start; a 500 answers the exception's message to the client
  (`request-handler`, `cli/tik/serve.clj`), which is fine for the
  client, since it is that tenant's own data, but must never reach a
  log. Exceptions are logged by class and the route template, without
  message or data.
- **Metrics** are counters and histograms over the same vocabulary
  (requests, refusals per limit, which `refusal-counts` already counts
  per process, events and bytes stored, blob usage per store, export
  runs and their outcome, derivation cache hits), on the administrative
  listener of part 3, never on the tenant listener. A health check
  answers there too.
- **No tracing** of request bodies, and no third-party error reporter
  in the listening process.

Ranked alternatives:

1. **Chosen: a closed vocabulary with keyed pseudonyms.**
2. **Actor names in the clear, access restricted to operators.** Actor
   names are often people's names, and logs travel further than their
   access rules. Declined.
3. **No per-actor information at all.** An operator could not see that
   one actor of one tenant floods the server. Declined in favour of the
   pseudonym.

## Context

### What the code on origin/main already does

- Jetty 12 is the front end of every listener on ADR 0056's branch, on
  virtual threads, with credentials checked before a body is read; on
  origin/main da33280 the listeners still run http-kit
  (`start-store-router!`, `cmd-serve`, `cli/tik/serve.clj`).
- The limits of ADR 0050 part 5 run in `tik.limits` (merged in
  907247b): per-address buckets before routing, with
  `X-Forwarded-For` read only from `:trusted-proxies`, then per-actor
  request and byte buckets, events per submit and a blob quota per
  store, resolved per store through a `Policy` protocol so a portal can
  supply them.
- The sync API (`tik.sync-server`) authenticates every request by a
  connection assertion bound to the configured origin, and its change
  cursor is an index of the process: a random epoch and a sequence,
  which another replica or a restart answers 410.
- `heads` and `changes` ask a SQLite store which tickets changed since
  their last look (`Changes`, ADR 0020) and read events only of those,
  so their cost on a tenant follows its changes and the size of the
  answer. A warm `heads` over 3,374 tickets took the native server about
  40 ms on SQLite and about 190 ms on a file store (Mac mini,
  2026-12-25, kajero 176ed510).
- The admission gate (`tik.admit`) judges bytes, parents, signatures,
  the connection's actor and the write policy, and is shared by the
  server, the CLI's outbox and `tik import --verify`.
- The EventStore protocol has `has-event?` by ticket, add-only
  sidecars, and seams for definitions, trust inputs and blobs, and
  `tik.store-contract-test` runs every one of them against the file and
  SQLite backends.
- The git export job (`tik.store-export`) writes a store of any backend
  into a separate checkout, commits only files the store holds with the
  same bytes, pushes without force, and imports a moved remote through
  the admission gate.

### What is missing for a hosted tenant

Nothing on origin/main stops a listener off loopback from serving plain
HTTP, a static token, or an unauthenticated board; the role register of
ADR 0039 is on the branch stack under ticket 75ae4dbe-ce1e-4646-9ed0-69637395b53b and not merged; no
administrative interface exists; a replica does not offer events the
server lacks; and logs name actors. Parts 1 to 6 close those gaps, and
ADR 0050 rollout step 8 is their implementation.

### Accepted records this one builds on

ADR 0038 (no server key, connection assertions), ADR 0039 (the role
register, accepted 2026-12-10, kajero 465ee759, with its answers of
2026-12-13, kajero 0ecb64dd), ADR 0041 (one backend, a context per
store), ADR 0047 (passkey sessions), ADR 0048 (the server binary),
ADR 0050 (remote stores, accepted 2026-12-03), ADR 0052 (the warm
derivation cache, keyed per store), ADR 0055 (composite signatures)
and ADR 0056 (Jetty, accepted 2026-12-13).

## Resolved choices

These follow from accepted records and are not reopened here:

1. **No key in the service** for any actor of a tenant (ADR 0038,
   ADR 0050 part 8).
2. **No hosted bridges** in the first hosted release (ADR 0050 resolved
   choice 5), so `webhook github` and the pipelines are not part of the
   tenant listener. `rederive` serves anybody by design (ADR 0056
   item 4) and, if offered off loopback, follows part 1 like any other
   listener.
3. **Authenticated reads** for a hosted store (ADR 0050 resolved
   choice 7).
4. **Git as export and backup only** (ADR 0050 resolved choice 9).
5. **No server key signing heads** (ADR 0050 resolved choice 4);
   withholding stays detectable by witnesses and replicas comparing
   heads.

## Open choices

Each carries a recommendation for the maintainer.

1. **TLS 1.2 or 1.3 only.** Recommended: offer both, as part 1 says,
   because ADR 0050 part 5 names 1.2 as the floor and some corporate
   proxies still re-terminate at 1.2. Restricting to 1.3 is one
   configuration line once the first tenants' clients are known.
2. **Certificates.** Recommended: the deployment obtains them (ACME
   through cert-manager or the host's own client) and tik-server reads
   a key store it reloads; tik does not speak ACME itself, which would
   put an ACME client and its account key in the listening process.
3. **PROXY protocol v2** from a trusted proxy in place of
   `X-Forwarded-For`. Recommended: accept it as an alternative per
   trusted proxy when the first deployment's proxy speaks it, since it
   cannot be forged by a client at all.
4. **Mutual TLS from the proxy.** Recommended: not required in the first
   release; part 1 already keeps credentials encrypted on every hop.
5. **The provisioning token's lifetime.** Recommended: 24 hours, one
   use, one store, as part 3 says. A shorter lifetime is safer and
   fails tenants who set up across a weekend.

## Unverified

- Whether tik-server's native image terminates TLS through
  `SslContextFactory.Server` without native-image configuration; the
  measurement ran on the JVM. tik's native binaries already make
  outbound TLS connections (kajero 89a0472c), which is the client side
  only.
- Why TLS 1.3 handshakes were slower than TLS 1.2 in the measurement;
  the negotiated key-exchange group was not recorded.
- The cost of TLS at a reverse proxy, which was not measured.
- Whether Jetty 12.1.16's key-store reload (`KeyStoreScanner`) keeps
  open connections and picks up a renewed chain as part 1 requires.
- Whether `__Host-` cookies with `Path=/` work with the board's
  per-store routing without other changes; ADR 0047 scopes its cookie
  to `/s/<store>/`.
- Whether SQLite's online backup through `sqlite-jdbc` gives a
  consistent snapshot while the server writes; the SQLite store sets no
  journal mode, so it runs SQLite's default rollback journal.
- How many tenants one node holds; no tenant-sized load was run.

## Consequences

- `tik-server` gains a TLS configuration, refuses non-loopback
  listeners without it, and defaults every listener to 127.0.0.1.
- Off loopback, static tokens and anonymous reads end; a passkey
  sign-in works on the hosted origin once the tenant binds a credential
  for it.
- The hosted release waits for ADR 0039's register and for `actors` in
  the signed log, which moves metio phase 3 behind phase 2.
- A new administrative listener, a provisioning token and a portal key
  pinned by tik-server join the server; none of them can append an
  event.
- The client gains a refusal of `http` off loopback and a reverse want
  that offers the server events it lacks.
- The export job is nudged by every stored submit and counts its
  imports against the store's limits.
- Logs lose actor names and client addresses; operators correlate by
  pseudonym.
- PostgreSQL and an object store stay out of the first tenant release;
  one tenant lives on one node, and its availability is its restore
  time.
