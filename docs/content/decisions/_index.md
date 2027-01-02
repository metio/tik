---
title: Decisions
description: The architecture decision record — what was chosen, why, and what it rules out.
tags: [decisions, adr, design]
---

Every load-bearing choice in tik has a record: the decision, the context that
forced it, and the consequences that follow. Several exist to name something
tik will *not* do, which is the part that keeps the model small.

New here, read these four: [derived state is never
authoritative](/decisions/0013-derived-state-never-authoritative/) is the one
law written as a constraint on every future feature;
[coordination-free](/decisions/0021-coordination-free-horizontal-scaling/) is
its companion; [stored bytes are the hashed
region](/decisions/0007-stored-bytes-are-the-hashed-region/) is why
`sha256sum` alone audits a store; and [three
clocks](/decisions/0012-time-semantics/) is why a guard's meaning includes
which clock it reads.

These files live in the repository's knowledge bundle under `kb/decisions/`,
so a checkout and this site carry the same record.

## The laws

| Decision | What it settles |
| --- | --- |
| [0013](/decisions/0013-derived-state-never-authoritative/) | Derived material may be cached only if disposable and untrusted. |
| [0021](/decisions/0021-coordination-free-horizontal-scaling/) | No leader, no lock, no consensus — on any correctness path. |
| [0001](/decisions/0001-event-log-acceptance-test/) | The event-log acceptance test every feature must pass. |

## Derivation

| Decision | What it settles |
| --- | --- |
| [0005](/decisions/0005-stratified-negation/) | Negation inside the fixpoint must be stratified to stay deterministic. |
| [0003](/decisions/0003-conflicts-block/) | Concurrent conflicting assertions block guards; people resolve them. |
| [0016](/decisions/0016-explain-stability-contract/) | Explain's structured reasons are the stable API; the prose is not. |
| [0018](/decisions/0018-conformance/) | Conformance is the corpus, the laws, and the normative sweep semantics. |
| [0019](/decisions/0019-effects-observe-derivation/) | Effects observe derivation; transport is not a domain concept. |
| [0030](/decisions/0030-a-notebook-enters-a-ticket-through-a-probe/) | What a kajero notebook knows about a ticket enters it through a probe, as facts its guards read like any other. |

## Time

| Decision | What it settles |
| --- | --- |
| [0012](/decisions/0012-time-semantics/) | Three clocks, never conflated; the clock is part of the guard. |
| [0022](/decisions/0022-no-step-reads-the-future/) | The claimed clock is clamped to the evaluated clock. |

## The log and its bytes

| Decision | What it settles |
| --- | --- |
| [0004](/decisions/0004-mandatory-parents/) | Parents are mandatory; the log is a Merkle DAG. |
| [0006](/decisions/0006-hash-policy/) | SHA-256, self-describing ids, one algorithm per store. |
| [0007](/decisions/0007-stored-bytes-are-the-hashed-region/) | Stored bytes are exactly the hashed region; signatures are detached. |
| [0008](/decisions/0008-canonical-serialization-protocol/) | Canonical serialization is a versioned wire protocol. |
| [0017](/decisions/0017-deletion-and-compaction/) | Events are never deleted; blobs may be; nothing compacts into authority. |
| [0020](/decisions/0020-eventstore-contract/) | The contract every storage backend must honour. |

## Trust and authority

| Decision | What it settles |
| --- | --- |
| [0010](/decisions/0010-authority-model/) | Signatures establish authorship; authorization is derived. |
| [0011](/decisions/0011-log-admission-vs-trust/) | The log admits all well-formed claims; trust is evaluated, not filtered. |
| [0009](/decisions/0009-unknown-data-policy/) | Unknown data is handled differently per layer, on purpose. |
| [0014](/decisions/0014-artifact-semantics/) | The artifact hash is in the trust domain; the blob is not. |
| [0015](/decisions/0015-process-definition-trust/) | Definition hash is identity; publication signatures are authority. |
| [0002](/decisions/0002-pinned-process-versions/) | Tickets pin their definition hash; migration is an event. |
| [0023](/decisions/0023-key-bindings-are-evidence/) | A verified key binding grants signing authority; pinned keys anchor it. |
| [0024](/decisions/0024-link-values-name-foreign-tickets/) | A link's value names its referent; a foreign ticket carries the head observed. |
| [0025](/decisions/0025-the-evidence-bundle-is-a-versioned-format/) | The evidence bundle is a named, versioned format; a badge names the derivation. |
| [0026](/decisions/0026-a-binding-policy-names-who-may-bind-which-actor/) | A binding policy names which subject may bind which actor; a bound key speaks only while its token was live. |
| [0031](/decisions/0031-a-pipeline-is-a-ticket-that-lives-only-in-its-bundle/) | A pipeline run is one ticket in a throwaway store, its jobs bind their own keys, and the bundle it publishes is the only record. |
| [0032](/decisions/0032-the-sticky-carry-enters-by-stratum/) | Guards read the sticky carry from the first sweep, and :after admits a carried stage only in its own stratum. |
| [0033](/decisions/0033-a-stratum-counts-every-wait/) | A negated stage must enter for good before its negator is first judged, counting every stage reference it waits on and every negation parity. |
| [0034](/decisions/0034-a-rollout-subject-need-not-be-a-git-repository/) | A rollout takes its members from a declared population, and a subject needs no git repository. |
| [0035](/decisions/0035-a-binding-token-commits-to-its-key/) | A binding counts only when its token names the key it binds, through its nonce or an audience suffix. |
| [0036](/decisions/0036-post-quantum-signatures-are-hybrid/) | Superseded by 0055: post-quantum signatures arrive as a hybrid ML-DSA-65 sidecar beside SSHSIG, with a store policy, a witness anchor, and the content hash as a parameter of the format version. |
| [0038](/decisions/0038-one-shared-server-holds-no-keys/) | One shared server per organisation holds no signing keys; agents sign their own events, prove their actor per connection, and receive work through roles. |
| [0037](/decisions/0037-a-batch-review-is-a-scoped-delegation/) | One signature approves a reviewed batch, through a delegation scoped to the shown heads and the verdict fact, valid for at most five minutes; amended by 0068, which names the events by digest. |
| [0039](/decisions/0039-the-role-register-is-a-signed-log/) | The role register is a log of edits signed by authorities its genesis names by key, and a role a definition reserves for humans refuses agent actors. |
| [0040](/decisions/0040-a-notifier-pushes-hints-not-evidence/) | A local notifier pushes hints of verified stage changes to subscribers on a private Unix socket, never evidence. |
| [0041](/decisions/0041-one-backend-serves-several-stores-each-in-its-own-context/) | One backend serves several stores, each in its own context with its own key, actor, actors file, board and MCP token, and refuses to start when any store fails to open. |
| [0042](/decisions/0042-a-multi-store-backend-runs-each-pipeline-as-a-child-process/) | A multi-store backend runs each pipeline as a child process on a grid with jitter, never overlapping, bounded and reported, and watches mailboxes only with DKIM at a pinned verifier and TLS that names the host. |
| [0043](/decisions/0043-a-mail-reporter-is-a-keyed-pseudonym/) | The mail bridge records a DKIM-authenticated sender of a new ticket as a keyed HMAC pseudonym, keeps the address in a private table outside the store that an erasure request empties, and refuses blocked senders before writing anything. |
| [0044](/decisions/0044-a-library-reads-one-ticket-and-never-writes/) | `tik.api` reads, verifies and derives one ticket in process, read-only, without starting a process, with the ladder `tik verify` runs. |
| [0045](/decisions/0045-bridge-github-reruns-a-tickets-probe-when-its-pull-request-changes/) | `bridge github` watches the pull requests of open tickets through one GraphQL query per repository and re-runs each ticket's own probe when its pull request or the ticket's own events changed, so agents wait on the derived stage instead of polling GitHub. |
| [0046](/decisions/0046-bridge-github-reads-actions-runs-conditionally/) | `bridge github` reads each repository's newest Actions runs with the ETag of its last sync, skips a repository that answers 304, reads every repository in full once a day, and defers an owner's remaining repositories when its token runs low. |
| [0027](/decisions/0027-a-pinned-issuer-key-is-its-kid-and-its-material/) | A pinned issuer key is identified by its kid and its key material; a reused kid keeps both keys. |
| [0028](/decisions/0028-a-spiffe-jwt-svid-binds-like-an-oidc-token/) | A SPIFFE JWT-SVID binds like an OIDC token; its trust domain is its issuer. |
| [0029](/decisions/0029-relations-are-events-no-stage-reads/) | A relation between tickets is its own event kind, with a closed vocabulary that no stage reads. |
| [0047](/decisions/0047-the-board-is-a-per-role-inbox-and-a-passkey-signs-a-browser-in/) | The served board is a per-role inbox derived by `tik next`'s own code, and a user-verified passkey, bound by its actor's signed attestation, signs a browser in to a keyless, read-only board. |
| [0048](/decisions/0048-the-cli-and-the-server-are-two-binaries-over-one-core/) | `tik` and `tik-server` ship as two native binaries from one commit over one shared core; the CLI carries no listener and no MCP, and the server starts `tik` for every write. |
| [0049](/decisions/0049-a-bridge-commits-what-it-wrote-and-a-hint-may-name-changed-facts/) | A polling bridge with a `:git` block commits exactly the files it wrote under the store's flock and pushes them, retrying what it could not; a notify subscriber may name facts and is then also woken, by name and never by value, when one of them changes without a stage change. |
| [0050](/decisions/0050-one-cli-speaks-a-local-or-a-remote-store/) | One `tik` CLI speaks a local store or a remote one through a verified local replica; the server verifies signatures, actor and write policy before it stores what clients sign, never signs, and keeps its storage behind the EventStore seam, with git as an export. |
| [0051](/decisions/0051-bridge-pimdir-reads-a-local-pimdir-store-as-its-reader/) | `tik bridge pimdir` reads a local pimdir store as its spec-conforming reader (read-only, lock-free, every body checked against its BLAKE3 name), follows its change feed from a cursor kept outside both stores, and hands each message to the ingest entry point every mail bridge shares. |
| [0052](/decisions/0052-a-server-keeps-a-warm-derivation-cache-keyed-on-every-input/) | A long-running server keeps each ticket's derived record in memory, keyed on its events, pinned definition, role register and trust files, valid until the next instant a time guard can change, and serves the board's data with a weak ETag and gzip. |
| [0053](/decisions/0053-an-imap-mailbox-reads-named-folders-and-prefix-patterns-and-idles-on-one/) | An IMAP mailbox reads named folders and prefix patterns of its own account's personal namespace, resolved on every poll and wake; a watch IDLEs on the first folder and reads the others from their UID cursors on every wake; POP3 refuses folders. |
| [0054](/decisions/0054-a-ticket-pins-only-a-published-definition-in-a-store-that-registers-actors/) | Every write that pins a process definition refuses one no registered actor has signed, by default whenever the store's `actors` file registers an actor; `definitions.edn` states the rule (`:any`, `:published`, `:published-by-another`), and `--published-only` and MCP raise it per call but never lower it. |
| [0055](/decisions/0055-every-signed-object-carries-one-mandatory-composite-signature/) | Every signed object carries one mandatory RFC 10073 composite ML-DSA-87 signature (`id-MLDSA87-ECDSA-P384-SHA512`) under a dedicated key registered in `actors`; derivation credits only events a composite or the store's signed migration anchor covers, with no toggle and no classical-only path. |
| [0056](/decisions/0056-tik-server-serves-http-through-jetty-12-with-limits-set-after-authentication/) | tik-server serves every HTTP listener through Jetty 12 on virtual threads; a handler checks the credentials before reading the body, which streams against 64 KiB without them and 64 MiB with them on `/v1/` and `/mcp`, with header limits, idle timeouts and a minimum data rate as configuration; babashka keeps http-kit. |
| [0057](/decisions/0057-a-hosted-tik-server-listens-off-loopback-only-behind-tls/) | A hosted tik-server listens off loopback only on its own TLS listener and answers nothing there without an assertion or a passkey session; a tenant is provisioned from events its own keys signed, lives in one SQLite store, restores by union with its export and replicas, and leaves no byte it wrote in a log. |
| [0058](/decisions/0058-a-browser-writes-with-a-delegated-composite-key-and-a-passkey-assertion-per-event/) | Proposed: a browser writes with a composite session key its actor delegates to it from the CLI after comparing a code, and every event it signs also carries a user-verified passkey assertion over the event; both must verify for the event to count, and the server holds no key. |
| [0062](/decisions/0062-a-client-in-direct-server-mode-keeps-no-ticket-data-and-trusts-the-servers-derivation/) | A store entry may say `:mode :direct`; such a client keeps no ticket data, reads the server's derivation through an authenticated API, signs every write after checking the bytes `prepare` composed, fails closed when the server is unreachable, and the git store becomes the server's export and backup. |
| [0063](/decisions/0063-a-definitions-regex-runs-under-a-step-budget/) | Proposed: the `:re` matches of one schema check share a fixed budget of 1,000,000 character reads; a check past it derives `:schema/unsupported`, with no wall clock in the kernel, and `tik-server rederive` refuses a derivation past 30 seconds. |
| [0065](/decisions/0065-a-ranked-list-orders-a-roles-tickets-on-request-and-stores-nothing/) | Proposed: `tik next --rank` orders the tickets a role could start by named keys, with a reason for every place and every ticket held back; the order and what only the caller knows are arguments, one old ticket at a time moves to the front, and nothing is started or stored |
| [0066](/decisions/0066-agent-sessions-are-supervised-from-outside-with-local-state-and-no-event/) | Proposed: `tik dispatch` supervises the agent sessions of a role from outside, through configured commands; it ends a session nothing spares, holds back a group that fell silent together, gives a ticket up after repeated stalls, keeps its state in local files and signs no event. |
| [0067](/decisions/0067-a-probe-is-told-its-store-and-may-run-in-a-scratch-directory/) | Proposed: a probe gets the store tik was started for and none of the variables a bridge reads a secret from; `:probe-cwd :scratch` runs it without a checkout in a private directory that is removed afterwards; a sweep names what it could not probe and exits 1 when this host meets a need of the blocked tickets for no open ticket that has it. |
| [0068](/decisions/0068-a-batch-reviews-delegation-names-the-digests-of-the-events-it-approves/) | One signature approves a reviewed batch through a delegation that names each verdict event by the SHA-512 of its bytes; no throwaway key exists, and a store admits a named event only once it holds the delegation. |
| [0069](/decisions/0069-a-signed-policy-ticket-per-role-decides-what-its-dispatcher-starts/) | Proposed: `tik dispatch plan` derives what a role's dispatcher starts, continues and ends from a signed policy ticket per role, layered field by field, and the caller's readings; a damaged policy starts nothing and ends nothing, and the answer is stored nowhere. |
| [0070](/decisions/0070-the-reviewer-picks-in-tik-and-a-stage-orders-what-they-see/) | `tik review --pick` shows every waiting item and signs the marked ones; what it shows is derived, and a stage may order it with `:review` and hides nothing. |
| [0071](/decisions/0071-a-client-carries-out-the-dispatch-answer-and-remembers-only-its-own-starts/) | Proposed: `tik dispatch run` in `:mode :run` carries out the server's dispatch answer through commands its account configured; it judges no ticket, signs no event, remembers only the starts it tried, and repeats one only for a cause. |
| [0072](/decisions/0072-the-server-probes-a-ticket-after-an-event-on-it-and-on-request/) | An `:on-change` pipeline probes a ticket soon after an event on it, and when a registered actor asks with `tik probe <id> --server`; one queue per store runs one probe at a time as the pipeline's delegate, and a request carries a ticket id and nothing else. |
