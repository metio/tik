---
type: decision
status: accepted
date: 2026-12-13
title: tik-server serves HTTP through Jetty 12, reads a request's headers before its body and sets the body limit per request once the credentials are checked; babashka keeps http-kit
supersedes: null
---

# ADR 0056: tik-server serves HTTP through Jetty 12

## Decision

Accepted by the maintainer on 2026-12-13. Implemented as `tik.http-front`
and `tik.http-jetty` under ticket d9cab59f of the metio store. Each
choice names the alternatives and why it was taken, ranked by security
first, then extensibility and re-use, then performance.

**The JVM and native-image tik-server serve every HTTP listener through
Jetty 12's core API (no servlet layer), on virtual threads. A handler sees
a request's headers before any of its body. It checks the credentials
first, then reads the body as a stream counted against the limit the
credentials allow, and answers 413 the moment the count passes it,
without buffering what came before. babashka has no Jetty and keeps the
http-kit it ships; `dev/http-front-end-probe.sh` runs the same hostile
clients against both and states which probes babashka is expected to
fail.**

1. **Jetty 12, not Netty through aleph, and not http-kit.** Measured on the
   Mac mini (darwin-aarch64, GraalVM for JDK 25.0.4) on 2026-12-13, with
   one prototype per library serving the same handler and built as a
   standalone native image beside a baseline image of Clojure alone:

   | | http-kit 2.8.1 | Jetty 12.1.16 | aleph 0.9.12 (Netty 4.1.141) |
   |---|---|---|---|
   | native image | 19.4 MB | 22.7 MB | 45.1 MB |
   | over the 14.9 MB baseline | +4.5 MB | +7.8 MB | +30.2 MB |
   | resolved artifacts (excluding Clojure) | 1 | 5 | 33, with epoll, kqueue and io_uring native libraries |
   | native-image configuration | none | none | `--initialize-at-build-time=io.netty` with run-time exceptions for io_uring, epoll and kqueue, found by trial over more than a dozen failed builds |
   | RSS, 2000 connections holding half a head | 42–45 MB | 32–57 MB | 159–167 MB |
   | silent connections closed by the idle timeout (30 s) | never | after 30 s | after 30 s |
   | a body trickled at 0.5 B/s | read forever | refused after 2 s | read forever |
   | 64 KiB of header fields | answered 200 | 431 | 431 |
   | headers before the body | no: the whole body is read first | yes | yes, with `:raw-stream?` |
   | requests per second, 8 clients, a new connection each | 32 000 | 18 000–30 000 | 35 000 |

   Linked into the real `tik-server` image beside http-kit, Jetty adds
   3.87 MB (87.5 MB to 91.4 MB, +4.4 %); dropping http-kit from the image
   gives part of that back.

   Netty would serve tik as well as Jetty does at the protocol level, but
   it is a toolkit: idle handling, aggregation limits, keep-alive,
   100-continue, a minimum data rate and the per-request body limit are
   handlers we would assemble and own. Its native image needs every
   `io.netty` class initialized at build time, which freezes whatever
   those classes compute at start-up (platform detection, allocator
   sizing) into the binary, and its dependency tree brings its own malli
   (0.20.4 against tik's 0.20.3) and three transports' native libraries.
   Jetty does all of the hardening as configuration, needs no native-image
   configuration at all, and is maintained by the Eclipse Jetty project, which
   publishes security releases on the 12.1 line. http-kit stays only where it has to (babashka):
   it reads the whole body before the handler runs, so a limit cannot
   depend on who sent it, and it has no idle timeout, no data rate and no
   limit on the size of a head.

2. **The credentials decide the limit, and only on the paths that need
   more.** Every body starts at 64 KiB. The handler of `/v1/` raises it to
   the sync API's 64 MiB (`tik.sync-server/max-request-bytes`) once the
   request's connection assertion (ADR 0038) holds, and the handler of
   `/mcp` to MCP's 1 MiB message limit once the assertion or the bearer
   token holds, also below `/s/<store>/`; a handler raises it with
   `tik.http-front/allow-body!` before it reads the body. The credentials
   are read from the headers, so no request is ever buffered to find out
   who sent it: one without them is answered 401 before any of its body
   is read. A declared `Content-Length` over the limit fails the first
   read without reading a byte, one past 64 MiB is answered 413 before a
   handler runs, and a chunked body is counted as it arrives. A read past
   the limit is answered 413 whatever the handler made of the failed read.
   `webhook github` starts its bodies at the largest delivery it reads,
   since a delivery proves itself by the HMAC over its body, and
   `rederive` at 64 MiB. The board's GET routes take no body at all.

3. **The hardening is Jetty's, configured once in one namespace.**
   - Header size: 16 KiB for a request head, 431 above it. Jetty parses a
     head with a state machine; a 60 KiB field line of whitespace was
     refused with 431 in under a millisecond.
   - Idle timeout: 30 s on the connector, so a connection that stops
     sending is closed.
   - Minimum data rate: a request body slower than 1 KiB/s, judged once
     10 s have passed since its first read, is answered 408. tik's body
     stream measures this per request, because Jetty 12.1.16 offers no
     per-request check. `HttpConfiguration.setMinRequestDataRate` and
     `setMinResponseDataRate` are inert: no class of jetty-server, -http,
     -io or -util reads them, and a body trickled at 0.5 B/s was read for
     50 s with them set. `MinimumDataRateHandler` refused that body after
     2 s on a fresh server, but it divides the bytes *every* request has
     read since the server started (StatisticsHandler's `getBytesRead`)
     by the time this request has taken. After one 900 KiB upload to
     `/mcp`, the native tik-server read a 0.5 B/s body for 40 s.
   - Writes: the idle timeout closes a connection whose client stops
     reading; a client that reads a byte now and then within it is not
     refused, for the same reason Jetty's response rate is not used.
   - Framing: Jetty parses a trailer section as fields, so a request line
     there is never a second request. A body Jetty cannot parse fails the
     handler's read and is answered 400, whatever the handler made of the
     failed read; pipelined requests are answered in order.
   - Threads: the selector reads heads without a thread; a handler runs
     on a virtual thread, so a blocked body read holds no platform
     thread.
   - No connection cap. A connection that has not finished its head costs
     about 6 KB to 12 KB and no thread (2000 such connections: 32 MB to 57 MB RSS),
     and an ordinary client was answered at once throughout. A cap would
     hand an attacker the server's availability for the price of the cap
     in sockets, the finding that sank the hand-written gate. The
     descriptor limit of the process bounds what remains; a connection
     that trickles its head at 0.5 B/s stays open until it reaches the
     header limit, so a deployment exposed beyond loopback sets that
     limit deliberately.
   - Accepting: the accept-loop probe runs the server with 128
     descriptors, exhausts them and checks that it accepts again once
     they are free.

4. **Every listener moves.** `serve` (board, `/mcp`, `/v1/`), the multi-store
   router of `backend`, `webhook github` and `rederive` share one front end.
   A consistent choice means one set of limits, timeouts and probes; a
   listener left on http-kit would keep every gap of the table above. The
   webhook's body is verified by its HMAC, so it keeps its own limit
   (`max-delivery-bytes`, read as a stream); `rederive` takes bundles from
   anybody by design and keeps 64 MiB for everyone.

5. **A thin Ring adapter of our own.** The handlers stay Ring functions.
   The adapter builds the request map from Jetty's `Request` (method, raw
   path, query, lower-cased headers) with `:body` an `InputStream` that
   counts and throws past the request's limit, and writes a Ring
   response's status, headers and string, bytes or stream body. ring's
   `ring-jetty-adapter` (1.15.6) is not used: it brings Jetty's ee9
   servlet and WebSocket layers, ring-core and ring-jakarta-servlet, none
   of which tik needs, and lags Jetty by two releases (12.1.14).

6. **babashka keeps http-kit, and the difference is written down.**
   `dev/http-front-end-probe.sh bb` runs the same probes against the
   http-kit inside babashka. Under babashka v1.13.229 on 2026-12-13 four
   failed and are expected to: `unauthenticated-chunked` (http-kit reads
   about 10 MiB of a chunked body before it refuses it) and the three
   timing probes (`idle-timeout`, `slow-body`, `unread-answers`). babashka is the development and test
   harness; the shipped binaries are native.

## Context

The sync API accepts submits and blobs up to 64 MiB (ADR 0050), while
http-kit's default body limit is 8 MiB and applies before the handler
runs, to every request alike. Raising it for everyone would let any
client make the server buffer 64 MiB per request. Ticket 73428367 tried a
hand-written gate in front of http-kit that read the head first. An
adversarial review on 2026-12-13 (kajero f7eeefef) found trailer
smuggling into http-kit, thread pinning, slowloris through the gate's
256-connection cap, an accept loop that died on any IOException, and a
quadratic header pattern. The maintainer chose a hardened server library
instead on 2026-12-13 (kajero a8d02212), Jetty 12 planned and Netty to be
compared first, under the standing order: the most secure first, then
the most extensible, then the fastest.

`dev/http-front-end-probe.sh` holds one probe per finding and per
requirement. Run on the Mac mini on 2026-12-13 against the native
`tik-server` built from main (909969f, http-kit 2.8.1), eight of its
thirteen probes failed:

- `keep-alive`: of two pipelined requests, the second asking to close
  the connection, only one was answered (four of five variants by hand);
- `header-flood`: a 256 KiB head was answered 200;
- `unauthenticated-small`: 1 MiB without credentials was read whole and
  answered 401;
- `unauthenticated-chunked`: a chunked body without credentials was cut
  off only after about 12 MiB;
- `authenticated-large`: 9 MiB with the bearer token was refused with 413;
- `idle-timeout`: a silent connection was still open after 75 s;
- `slow-body`: a body at 0.5 B/s was still read after 40 s;
- `unread-answers`: a connection whose client never reads stayed open.

That was the first version of the probes, and the implementation changed
four of them: `authenticated-large` sent 9 MiB to `/mcp`, which MCP's
own 1 MiB message limit refuses on any front end, and became
`authenticated-past-small` (900 KiB), and `unauthenticated-small`,
`unauthenticated-length` and `unauthenticated-chunked` accept the 401 a
handler answers without reading the body; `past-every-limit` was added.
Against the native `tik-server` of this implementation, on the same host
and day, all fourteen probes passed: a request line in a trailer answered
400, a 256 KiB head 431, a body without credentials 401 unread (an
endless chunked one after 4 chunks of 64 KiB), a declared 65 MiB 413, a
silent connection closed after 30 s, a body at 0.5 B/s 408 after 10 s,
and a client that never reads was dropped while others were answered.
Trailer smuggling, the quadratic head, a declared 9 MiB without
credentials, 1000 half-sent requests and accept-loop survival held on
http-kit itself; they were the gate's findings and stay as regressions
for the front end that replaces it. The http-kit inside babashka passed
`keep-alive`, `header-flood` and `trailer-smuggling` too (item 6).

## Consequences

- `tik.http-jetty` owns the HTTP front end of the JVM and the native
  image, behind `tik.http-front`, which babashka loads too. Its limits
  and timeouts are constants with docstrings. `dev/native-smoke.sh` runs
  every probe but the three timing ones against a native server binary;
  `dev/http-front-end-probe.sh` runs them all.
- The `:native` and `:test` aliases carry `org.eclipse.jetty/jetty-server`
  in place of http-kit (jetty-http, jetty-io, jetty-util and slf4j-api
  come with it). Jetty logs to SLF4J's no-op provider, and tik-server
  prints SLF4J's three-line notice that no provider is bound when it
  starts serving. The server image is 90.4 MB, against 87.5 MB built
  from main 909969f with http-kit (darwin-aarch64, dynamic).
- babashka and the native image answer hostile clients differently. The
  probes say which; the JVM test suite keeps testing handlers as Ring
  functions and does not depend on the front end.
- The rate and quota limits of ADR 0050 part 5 (`tik.limits`) run in the
  handlers, on the request map the front end builds: its `:remote-addr`
  is the peer Jetty reports. They count every request whose head
  completed, so a burst from one address is answered 429 by the handler
  while the front end keeps its own limits underneath.
- A client without credentials is answered 401 without its body being
  read, where http-kit read up to 8 MiB of it first; one with credentials
  can send up to 64 MiB to `/v1/`.

## Alternatives considered

- **Netty through aleph**: rejected on image size (+30 MB), native-image
  configuration that initializes all of Netty at build time, memory per
  idle connection, and the hardening we would assemble ourselves; see
  item 1.
- **The hand-written gate in front of http-kit (ticket 73428367)**:
  rejected after its review; every fix would be more of our own HTTP
  parsing.
- **Keeping the gate but re-framing every forwarded request with a
  Content-Length** (the review's cheaper variant): closes trailer
  smuggling but leaves timeouts, data rates and the accept loop to us.
- **http-kit with a larger `:max-body`**: lets any client make the server
  buffer 64 MiB.
- **Undertow**: also reads headers before the body and is configurable,
  but was not measured; Jetty's handler set covered every requirement
  first.

## Implementation tickets

- d9cab59f-26cd-463c-b786-945df6c970b1 (metio store): this decision and
  its implementation.
- 73428367-8c58-498a-ac0b-fd8ebb36885d (metio store): the body limit of
  the sync API that started it; its branch `fix/server-max-body` is not
  merged.

## Open items

- The front end's own Jetty `Server` version is reported nowhere
  (`setSendServerVersion false`).
- Whether a deployment beyond loopback wants an accept-rate limit
  (`AcceptRateLimit`) is left to that deployment's ticket.
