---
type: decision
status: accepted
date: 2026-12-01
title: bridge github reads each repository's Actions runs with the ETag of its last sync and skips a repository that answers 304
supersedes: null
---

# ADR 0046: bridge github reads Actions runs conditionally

## Decision

Proposed on 2026-12-01 and accepted by the maintainer on 2026-12-13. It is implemented as the
incremental sweep of the `:actions` source of `tik bridge github`
(`tik.github-actions`, `tik.bridge-actions`), under ticket f0d9da85 of
the metio store. Each choice names the alternatives and why it was
taken, ranked by security first, then extensibility and re-use, then
performance.

**Each repository's newest page of completed runs on a watched branch is
read with `If-None-Match` naming the ETag of the last sweep that synced
it. A 304 skips the repository; any other answer syncs every active
workflow exactly as a sweep without a cursor does.** The cursor decides
when a repository is read, never what is written, so the events stay a
pure function of GitHub's history (ADR 0021).

## Measurements

One sweep of the metio organisation on 2026-12-01 (22:00 UTC), read
through the bridge's own functions without a store, sent 162 requests:
one page of the organisation's repositories (57, of which 48 are
watched), 48 pages of runs (one per repository and branch, 100 runs,
about 1.3 MB each) and 113 pages of workflow history for 108 active
workflows. It moved about 100 MB and took 247 s, which matches the
3.5 to 5.5 minutes the bridge's sweeps take. Every 10 minutes that is
about 970 of the token's 5000 requests an hour, on a token the agents
share.

A 304 to a conditional request did not count: five 304s left
`x-ratelimit-used` where it was, while three 200s around them raised it
by three (metio/tik's runs listing, 2026-12-01 22:05 UTC).

The incremental sweep, run three times on 2026-12-02 through the same
read path without a store and from an empty cursor, sent 160 requests
in 256 s on the first sweep. The two sweeps after it, 70 s and 10
minutes later, each sent 49 requests in 28 s: the organisation listing
and 48 runs listings answered 304, so one request was billed.

## Choices

1. **Change detection by ETag on the runs listing.** A 304 costs no
   primary rate limit and carries no body. A quiet sweep then bills one
   request (the repository list) and reads 48 empty answers. Any change
   to a run on the first page moves the ETag, including a re-run whose
   attempt changes its conclusion, because the listing holds each run's
   conclusion and attempt.
   - Rejected: a high-water mark (the newest run id or `created_at`
     seen). A re-run keeps its run id and creation time, so a run that
     turns from failure to success, or the reverse, after the bridge saw
     it would never be read again. It would also need its own query for
     "newer than", which GitHub's runs listing offers only as a
     `created` filter.
   - Rejected: `Last-Modified`. GitHub sends no `Last-Modified` on the
     runs listing (checked on the same request), only an ETag.
   - Rejected: one GraphQL query for repository activity. By
     introspection on 2026-12-01, `Repository` has no field naming
     workflows or runs; a `Workflow` node is reached only by its id and
     its `runs` take no branch or status filter, and `WorkflowRun`
     carries no conclusion of its own (only through `checkSuite`). The
     bridge would need the REST listing to find the workflows anyway,
     every GraphQL query costs at least one point of its own limit, and
     a 304 costs nothing.
   - Rejected for now: a second ETag per workflow history. A changed
     repository costs 1 + W requests, W its active workflows (median 2,
     at most 6 on 2026-12-01). Skipping unchanged workflows inside a
     changed repository is sound only when their earlier history fit on
     one page, and the saving is about one request per change; it can
     follow on the same cursor.
2. **The cursor never decides what is written.** A repository without a
   usable entry, with an ETag older than `:max-age` (P1D), or whose last
   sync failed, is read without a validator and synced in full,
   including the 14-day lookback. A cursor written under other settings
   (process and its definition, actor, conclusion sets, lookback,
   `:max-pages`) is ignored. A corrupt or missing cursor reads as empty,
   so it costs one full sweep and never an event. `:max-age` bounds
   what an ETag cannot show, a re-run beyond the listing's first page or
   a store restored from an older copy, to one day.
3. **A repository is remembered only after a clean sync.** A sync that
   throws, or that meets a streak starting beyond `:max-pages`, leaves
   no entry, so the next sweep reads it in full as today's bridge does.
   A repository that left the watched set (deleted, archived, excluded)
   loses its entry.
4. **The cursor reuses the `:pulls` machinery.** `tik.bridge-cursor`
   holds the file location (`$XDG_STATE_HOME/tik/bridge-github/
   actions-<hash>.edn`, one per store), the tolerant read and the atomic
   write both sources use, and the source reads GitHub at most once per
   `:min-interval` (PT1M, the floor) through the same check as `:pulls`.
   The cursor stays outside the store because it is not evidence (ADR
   0013).
5. **Rate limits stop the owner, never drop a repository.** Every
   answer's `X-RateLimit-Remaining` is kept per owner, because each
   owner may have its own token. Once it falls below `:reserve` (1000,
   a fifth of the hourly 5000 left for the agents), or GitHub refuses a
   request for its rate limit (429, or 403 with `Retry-After` or no
   requests left, beyond the 60 s briko.http.json waits for), that
   owner's remaining repositories are deferred: each is printed and
   counted, the shortfall is an error so the sweep exits 1, and their
   cursor entries stay as they were. Repositories are read
   least-recently-checked first, so the deferred ones lead the next
   sweep and none waits behind the others for good.
   - Rejected: waiting for the reset inside the sweep. It holds the
     timer's unit for up to an hour and overlaps the next sweep.
   - Rejected: continuing with the next repository after a rate-limit
     refusal. Every further request is refused too and only adds to the
     secondary limit.
6. **Archived repositories and repositories without workflows.**
   Archived and disabled repositories were already skipped when the
   organisation is listed. A repository without workflows answers an
   empty listing whose ETag does not move, so it costs a free 304 and
   needs no extra request to find out.
7. **The webhook driver is unchanged.** A `workflow_run` delivery syncs
   the delivered workflow without the cursor; the next poll then sees
   the moved ETag and syncs again, which writes nothing.

## Consequences

- A quiet sweep bills one request instead of 162 (measured without a
  store, not on the production bridge). Each changed repository bills
  1 + W, and every repository is read in full once a day.
- The `:actions` block takes `:max-age`, `:reserve`, `:min-interval`
  and `:state-dir`.
- Losing `$XDG_STATE_HOME/tik/bridge-github/` costs one sweep at
  today's price.
