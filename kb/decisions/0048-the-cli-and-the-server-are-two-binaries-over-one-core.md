---
type: decision
status: accepted
date: 2026-12-03
title: tik keeps one binary until the server stops linking the CLI's verbs, then ships tik and tik-server from one commit over one shared core
supersedes: null
---

# ADR 0048: The CLI and the server become two binaries over one core

## Decision

Proposed on 2026-12-02 and accepted by the maintainer on 2026-12-03.
This ADR, two measuring entry points (`tik.main.cli`, `tik.main.server`)
and the tooling that measures them landed under ticket 1d77dcda of the
metio store. The migration's first three steps, the split release
included, landed under ticket d245b232; how the build differs from the
plan below is under "As built". Choices are ranked by security first, then reusability, then
performance.

**tik is split into three modules, core, cli and server, defined by what
each entry point reaches and checked by a test. It keeps shipping one
binary until the server's entry point no longer reaches the CLI's verb
table. From that release on it ships two native binaries built from the
same commit: `tik`, which carries no listener, and `tik-server`, which
runs `serve`, `backend`, `notify`, `mcp` and the other listeners and
starts `tik` as a child process for every write.**

A split today would buy little. The CLI-only image is 6 % smaller and
holds 5 % fewer reachable types, starts no faster, and the server-only
image is the same size as today's binary, because `tik.mcp` and
`tik.backend` run every tool and every single-store pipeline through
`tik.cli/run-argv` in process. The process that listens on a port keeps
every bridge, forge client, mail parser and bundle importer the CLI has.
That process is where the exposure is, so security ranks the server's
reduction first, and the release that delivers it is the release that
splits.

### Measurements

Measured on 2026-12-02 on the metio development host (16 cores, load
average 23 to 36 throughout, from other agents' builds), from branch
`design/cli-server-split` off tik origin/main 4844c315, with Oracle
GraalVM 25.0.4. The host has no static zlib, so all three images link
zlib dynamically; the release links it statically, which is why today's
released binary is larger (103,549,184 bytes for release
2026.11.29222652). The raw rows are kajero entry 1c9510c2 of the metio notebook; the tooling
is `dev/measure_split.clj` and `dev/ns_closure.clj`.

| | combined (`tik.main`) | CLI (`tik.main.cli`) | server (`tik.main.server`) |
|---|---:|---:|---:|
| binary bytes | 86,903,880 | 81,661,000 (−6.0 %) | 86,838,344 (−0.1 %) |
| image heap bytes | 46,268,416 | 43,057,152 (−6.9 %) | 46,268,416 |
| code area bytes | 40,121,088 | 38,093,472 (−5.1 %) | 40,075,840 |
| reachable types | 17,615 | 16,686 (−5.3 %) | 17,591 |
| reachable methods | 72,184 | 69,213 (−4.1 %) | 72,123 |
| namespaces AOT-compiled (tik's own) | 162 (98) | 138 (88) | 161 (97) |
| native-image seconds (nice 19) | 471 | 509 | 434 |
| build wall seconds, with uberjar | 622 | 546 | 527 |
| `--help`, median of 30 (ms) | 19.6 | 20.0 | 18.3 (refused, exit 2) |
| `ls` on the metio store, first run (ms) | 8,844 | 9,824 | n/a |
| `ls`, median of 30 (ms) | 305 | 309 | n/a |
| `ls`, median CPU of 30 (ms) | 280 | 280 | n/a |
| `serve --help`, median of 30 (ms) | 19.7 | 18.3 (refused, exit 2) | 19.2 |
| peak RSS of `--help` (KiB) | 19,464 | 19,112 | 17,036 (refused) |
| peak RSS of `ls` (KiB) | 83,480 | 83,776 | n/a |

- Start-up is the same for all three. The CPU time of `--help` is
  below `/usr/bin/time`'s 10 ms resolution in every image, and wall
  medians differ by less than their spread. The timed runs go round
  robin over the images, so the load falls on all of them alike. An
  earlier pass that timed one image after another showed the CLI's
  `--help` at 12 ms against 23 ms; two repeats did not reproduce it, so
  the difference came from the load.
- `ls` on a copy of the metio store (1,366 tickets, store commit
  7e1de9fa) costs 9 to 10 s when it derives every ticket and about
  0.3 s once the one-shot disk cache holds them, in both images. The
  binary is not what costs time there.
- Build times were taken at the lowest CPU and IO priority on a host
  loaded by other builds, so their differences are noise. The release
  workflow's native build took 6 min 10 s on run 46967033705
  (2026-12-02) on `ubuntu-latest`.
- The namespaces the CLI image no longer holds, from the AOT class
  lists: `tik.serve`, `tik.board-http`, `tik.board`, `tik.mcp`,
  `tik.backend`, `tik.backend-stores`, `tik.pipeline-run`,
  `tik.schedule`, `tik.notifier`, `tik.notify`; http-kit's server
  (`org.httpkit.server`, `.encode`, `.utils`); briko's MCP transports,
  sessions, cancellation, completion, logging, prompts and
  subscriptions; `briko.loopback`, `briko.backoff` and `briko.random`.
- The CLI image still holds `briko.mcp`'s core (through
  `briko.skill-catalog`, which `tik skill` uses), `briko.http.server`
  (through `tik.rederive`, whose `--serve` listens), `tik.webauthn` with
  its CBOR parser (through `tik passkey bind`), and the mail parsers.
- A server that does not link the CLI's verbs reaches 54 of tik's 99
  namespaces on 4844c315, against 98 for today's binary
  (`dev/ns_closure.clj` from `tik.serve`, `tik.board-http`,
  `tik.backend-stores`, `tik.pipeline-run`, `tik.notifier` and
  `tik.webauthn`). That is a static count, not a built image; its 54
  still include `tik.mailbox` and the mail parsers, which
  `tik.backend-stores` requires to check an IMAP pipeline's config.

### Module boundaries

The modules are namespace sets inside one repository and one
`deps.edn`. A module is what its entry point reaches, so the boundary is
a checked fact rather than a directory convention.

1. **core**, linked by both binaries:
    - the kernel, `src/tik/` (26 namespaces);
    - the stores (`tik.store.*` and the SQLite driver);
    - store context and ticket opening (`tik.cli-core`, `tik.context`);
    - signing and verification (`tik.sign`, `tik.verify`,
      `tik.identity-trust`, `tik.delegation-trust`, `tik.jwks`);
    - the read-only lenses (`tik.query`, `tik.inspect`, `tik.next`,
      `tik.render`, `tik.board`);
    - the derivation cache (see "The derivation cache");
    - CBOR and COSE key parsing, split out of `tik.webauthn`.
2. **cli**, in `tik` only: every verb of `tik.cli`'s dispatch that does
    not listen. This includes all bridges in their polling and watching
    forms, the gated agent surface (`tik agent set`, `tik probe`),
    authoring, review, bundles, `rederive` without `--serve` and
    `tik passkey bind`.
3. **server**, in `tik-server` only: `tik.serve`, `tik.board-http`, the
    WebAuthn ceremony (registration, assertion, client data and
    authenticator data), `tik.mcp` with both transports, `tik.backend`,
    `tik.backend-stores`, `tik.pipeline-run`, `tik.schedule`,
    `tik.notifier`, http-kit's server and briko's MCP transports. Two
    listeners hidden behind CLI flags today become server verbs:
    `bridge github --webhook` becomes `tik-server webhook github`, and
    `rederive --serve` becomes `tik-server rederive`.

Where the contested pieces go:

- **Bridges go to cli.** A bridge is an outbound client. systemd timers
  run it through the CLI, and the multi-store backend already starts it
  as a child of its own executable (`tik.pipeline-run/self-command`,
  overridable with the config's `:exec`), so the server needs no bridge
  code once that child is `tik`. `bridge imap --watch` holds an outbound
  connection and stays with the other bridges; only the inbound GitHub
  webhook moves.
- **MCP over stdio (`tik mcp`) goes to server.** All JSON-RPC parsing
  then lives in one binary behind briko.mcp's bounded stdio and HTTP
  bodies. Keeping stdio MCP in the CLI was declined: it would bring
  briko's MCP transports, sessions, cancellation and completion back
  into the binary every shell and script runs, which is most of what the
  CLI image sheds.
- **The gated agent surface stays in cli and is reached from MCP by a
  child process.** Each MCP tool starts `tik` with the tool's argv,
  the store and the agent's key, as a pipeline passes its delegate key,
  instead of calling `tik.cli/run-argv`. What a tool may do is decided
  by the CLI's gate, in one place. It costs one process start per tool
  call, about 20 ms by the table above, against tool calls that read or
  sign a store.
- **`tik bridge … --watch` stays in cli**; under the backend it is a
  continuous pipeline whose child is `tik`.

### Release coupling

1. **One release, two artifacts, one commit.** The release workflow
    builds both images from the same checkout; `SHA256SUMS` lists
    `tik-linux-amd64-glibc` and `tik-server-linux-amd64-glibc` beside
    `tik.jar`, and one cosign bundle signs it. There is no separate
    server version.
2. **Both binaries carry the build's identity,** the commit and a
    digest of the kernel sources, compiled in and printed by
    `tik version --edn` and `tik-server version --edn`.
3. **The server refuses a CLI of another build.** The server runs `tik`
    for every write, so when it starts it reads `tik version --edn`
    from the executable it will run (`:exec`, else `tik` beside itself,
    else on `PATH`) and refuses to start when the commit differs, naming
    both. This is the one place two builds meet. The store needs no
    version check of its own: events are canonical bytes whose format
    version every reader checks and refuses when unknown
    (`tik.canonical/hash-spec`), and derivation reads events, never
    derived state.
4. **Derived state is keyed by the kernel digest.** The one-shot
    `.derived-cache.json` is keyed by the store root and each ticket's
    inputs, not by the build. A `tik` of a new build can therefore read
    records an older build derived, and the reverse. With one binary
    this already happens between a running `tik backend` and the `tik`
    that `breto update` replaced on disk beneath it. With the kernel
    digest in the key, another build's records are a miss.
5. **breto packages.** `metio/packages` `tik.edn` gains a second entry
    in `:bins` for `tik-server`, so `breto update` installs both from
    one release and verifies both against one checksum file. A second
    package was declined: two packages update apart, which is the skew
    decision 3 exists to catch.
6. **The container image** carries both binaries. Its `ENTRYPOINT`
    becomes `tik-server`, because a container runs the service, and
    `tik` stays on `PATH` for the server's children and `docker exec`.
    Two images were declined for the reason two packages were.

### CI cost

- Pull requests run no native build today (only `native-smoke` under
  babashka), and that stays so. The closure check below adds a JVM
  start and a read of the `ns` forms, seconds per run.
- The release builds a second native image. Built one after the other
  in the release job, that adds about the 6 min 10 s the build step
  took on run 46967033705, to a job of 9 min 43 s; a matrix of two jobs
  keeps the wall time and adds the runner minutes. `native-smoke.sh`
  splits into a CLI part and a server part and runs once per binary,
  about two minutes in all, as today.
- A CLI image smaller by 6 % does not make its build noticeably
  cheaper; the measured differences in build time are within the noise
  of a loaded host.

### Hardening

The gain of the split is defence in depth, and it is smaller on the CLI
side than the namespace list suggests. Code that is reachable is not
code that runs: today's CLI parses no HTTP request unless a verb starts
a listener, and none does without a flag naming a port. What the CLI
binary gains is that no flag, `requiring-resolve` or future change can
make it listen, that a reviewer of the CLI reads no request parser, and
that a memory or deserialisation bug in a request parser is absent from
the binary every script runs. In the measured CLI image those are the
http-kit server, the board's HTTP handlers, the MCP transports and the
notifier's socket; `briko.http.server`, the WebAuthn ceremony and
`briko.mcp`'s core leave only with the moves listed under "Module
boundaries".

The server gains more, and only once it stops linking the CLI: the
process that listens on loopback and, for a webhook, possibly on a
public address, no longer carries the GitHub, GitLab, Odoo and Redmine
clients, the IMAP and POP3 parsers, bundle import, authoring or the
review signer. A bug in any of those then cannot be reached through a
request. The step-2 count of 54 against 98 namespaces is the size of
that gain, before `tik.mailbox` leaves too.

### Migration

1. **In the one binary, before any split.** Each move is its own
    change, measured with `dev/measure_split.clj` against the image
    before it:
    - `tik.cli` resolves every listening verb lazily (done for `serve`
      on this branch; `mcp`, `backend` and `notify` already were);
    - the GitHub webhook and `rederive --serve` move into their own
      server namespaces;
    - `tik.webauthn` splits into CBOR and COSE parsing (core) and the
      ceremony (server);
    - `tik.backend-stores` checks an IMAP pipeline's config by running
      `tik` (or a core function without the mail parsers) instead of
      requiring `tik.mailbox`;
    - `tik.mcp`'s tools and the single-store backend start `tik`
      instead of calling `tik.cli/run-argv`.
2. **The closure check.** From the first of those changes, CI runs a
    check that the `tik.main.cli` entry point does not reach
    `org.httpkit.server`, briko's MCP transports, `tik.serve`,
    `tik.board-http`, `tik.mcp`, `tik.backend` or `tik.notifier`, and,
    once the last move lands, that `tik.main.server` does not reach
    `tik.cli`. `dev/ns_closure.clj` follows only tik's own `ns` forms;
    the measured CLI image holds `briko.mcp` through
    `briko.skill-catalog`, which it cannot see. The check therefore
    reads the namespaces the AOT compile of each entry point writes
    (`clojure -T:build uber :main …`, a few minutes and no native
    build), or `ns_closure` is extended to read library sources from
    the classpath.
3. **The split release** ships both binaries. For one deprecation
    period, `tik serve`, `tik backend`, `tik notify` and `tik mcp` keep
    working through a shim in `tik`: it finds `tik-server` beside its
    own executable or on `PATH`, prints one line on stderr naming the
    new command, and replaces itself with
    `tik-server <verb> <args…>` by `exec`, so systemd units and agent
    clients see one process and the same exit codes. Without
    `tik-server` it exits 2 and names where the verb went, as
    `tik.main.cli` does on this branch.
4. **Units, scripts and agent configurations** change `tik serve`,
    `tik backend` and `tik mcp` to the `tik-server` forms on their
    owners' schedule; the shim covers the time between. On the metio
    host that is `tik-backend.service`, `~/.local/scripts/tik-serve` and
    the MCP client configurations.
5. **The shim is removed** in the first release after the deprecation
    period named on `docs/content/installation/upgrading.md`.

### As built

The split follows the steps above, with these differences:

- **The shim starts `tik-server` as a child instead of `exec`.**
  Neither the JVM nor a native image can replace its own process. The
  shim runs `tik-server <verb> <args…>` with the shim's stdin, stdout
  and stderr, stops it when it is stopped itself and exits with its
  code, so units and agent clients see the same output and exit codes,
  but two processes.
- **The server checks the commit and the kernel digest,** and checks
  them before `serve`, `mcp` and `webhook` as well as `backend`, since
  each of them starts `tik`. A `tik` that prints no build identity, as
  every one before the split, is refused too.
- **The GitHub webhook hands each delivery to the CLI.**
  `tik-server webhook github` checks the HMAC signature and the event
  kind, then runs `tik bridge github --delivery FILE` on one queue, so
  the GitHub client and the store writes stay in `tik`.
- **`tik notify desktop` stays in the CLI.** The desktop subscriber
  signs reviews with the maintainer's key, which is CLI work; every
  other form of `notify` is the server's.
- **`tik-server rederive` links the bundle reader** (`tik.bundle`),
  which it needs to open a bundle it re-derives; it links neither the
  importer nor `tik.audit`.
- **The closure check is a test,** `tik.module-closure-test`, which
  reads the `ns` forms of tik and of its libraries from the class path,
  so it sees `briko.mcp` behind `briko.skill-catalog` without an AOT
  compile. It follows `requiring-resolve` for the server as well, since
  a server verb that named the CLI would fail at run time.
- **`tik.jar` stays one uberjar of both** (`tik.main`), the portable
  download that runs every verb on any JDK; only the native images are
  split.
- **The one-shot derivation cache is keyed by the kernel digest**
  (`tik.cli-core/event-ids-fingerprint`); the warm in-memory cache lives
  only as long as its process and needs no key of its own.

### The derivation cache

The warm derivation cache of ticket 029b706a (metio/tik#208 at 848ada8,
`cli/tik/derivation_cache.clj`) belongs to **core**. Its key and records
are a pure memo over the store's own inputs: the event directory, the
pinned definition, the trust files and the time-guard horizon. It reads
nothing a server owns, and on that branch the CLI's one-shot `tik board`
(`tik.query`) already derives through `warm-records`. In core, every
lens keeps one derivation path, and `tik next` and `tik ls` can use it
once a later change persists its records or keys the disk cache the same
way. Only its lifecycle is server-specific: the warming pass a listener
starts (`warm-in-background!`) and the per-request binding of `*warm*`
(`request-scope`) are called from `tik.serve` and the backend's store
router, which are server modules. The resumed work keeps
`tik.derivation-cache` where it is, calls its warming functions only from
server namespaces, and adds the kernel digest of "Release coupling" 4 to
its key once the digest exists. Its decision record is ADR 0052.

### Alternatives

Ranked security first, then reusability, then performance.

1. **Chosen: modules and the closure check now, two binaries once the
    server stops linking the CLI.** It reduces the listening process,
    where the exposure is, and the CLI. Users migrate once. Until then
    the release, the packages and the units do not change.
2. **Two binaries now, the server linking the CLI (the measured
    `tik.main.server`).** The CLI sheds its listener code at once, the
    server sheds nothing, and users migrate before the change that makes
    the server smaller. It ranks below 1 because it pays the whole
    migration and release cost for the smaller half of the gain; it
    ranks above 3 on security because the CLI gain is real.
3. **Keep one binary, without the modules.** The status quo. Every
    process that listens carries every client and parser tik has, and
    nothing stops a future verb from adding another listener to the
    binary scripts run. It is the cheapest, and the numbers above give
    it no performance penalty against a split, so it would be the right
    choice if the server never stopped linking the CLI.
4. **One binary that selects a mode from `argv[0]` (`tik-server` as a
    link to `tik`).** It gives the migration of 3 in the split release
    without a second artifact, but every byte stays reachable in both
    roles, so it has none of the hardening. Declined.
5. **Two repositories or two `deps.edn` projects.** The module
    boundaries would then be enforced by the build, as pasejo's crates
    are, at the cost of a release pipeline per project and a version
    skew to manage. A native image already keeps only what its entry
    point reaches, so the closure check gives the same guarantee inside
    one project. Declined.

### Relation to pasejo

pasejo builds its server as its own crate (`crates/pasejo-server` on
metio/pasejo origin/main 7b47f11), which depends on
`pasejo-server-core` and on `pasejo-protocol` with its `age` feature
off, and not on the CLI. That is the shape the chosen alternative
reaches: the server links the shared core and its own modules, never
the command line. tik gets there without a second build file; the
closure check plays the role Cargo's dependency graph plays for pasejo.

## Consequences

- Two binaries, one package, one image, and the shim for one
  deprecation period.
- The split release adds one native build to the release job, about
  6 minutes on `ubuntu-latest`.
- `tik.cli` resolves `serve` lazily, like `mcp`, `backend` and `notify`,
  so an entry point that does not require `tik.serve` does not carry
  it.
- `dev/build-native.sh` builds `target/tik`, `target/tik-server` and
  `target/tik.jar`; with `TIK_MAIN` (and `TIK_TARGET`) it builds one
  image of another entry point, and `build.clj`'s `uber` takes `:main`
  and `:target`.
- `dev/measure_split.clj` and `dev/ns_closure.clj` measure any entry
  point, so what a later change does to either binary is one build and
  one command away.
