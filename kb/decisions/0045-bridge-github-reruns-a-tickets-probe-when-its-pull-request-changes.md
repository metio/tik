---
type: decision
status: accepted
date: 2026-12-01
title: bridge github watches the pull requests of open tickets and re-runs each ticket's own probe when its pull request changes
supersedes: null
---

# ADR 0045: bridge github re-runs a ticket's probe when its pull request changes

## Decision

Proposed on 2026-12-01 and accepted by the maintainer on 2026-12-13. It is implemented as the `:pulls`
source of `tik bridge github` (`tik.github-pulls`, `tik.bridge-pulls`),
under ticket 816531be of the metio store. Each choice names the
alternatives and why it was taken, ranked by security first, then
extensibility and re-use, then performance.

**For every unsettled ticket with a github.com `[:pr :url]`, the bridge
reads the pull request in one GraphQL query per repository, compares a
fingerprint of the answer with a cursor kept outside the store, and runs
the ticket's own process probe when it, or the ticket's own log, moved.**
The probe asserts what it reads as facts signed by the bridge actor;
stages derive from them, and `tik notify` pushes the stage change to
whoever waits. Agents and
`tik-merge` can wait on a stage instead of polling GitHub.

1. **Evidence enters through the ticket's own probe.** The bridge calls
   `tik.storeops/probe-ticket!`, the function `tik probe` runs, so the
   probe stays the one definition of what a pull request means for a
   stage, and the change-family process definitions stay as they are.
   The alternative, bridge-signed attestations of head, checks and merge
   (a `[:signed-by :bridge …]` guard reading `[:forge :pr …]` facts), was
   declined. It would put a second reading of GitHub beside the probe's.
   The two would disagree on a re-run check or a stacked pull request,
   where the probe applies rules GitHub's rollup does not. Every process
   definition would also change and need the maintainer's signature
   again. The attestation route would bind the facts to the bridge role,
   which the probe route does not: a probe fact counts whoever signs it,
   as it does when an agent runs `tik probe`. That is the trust the
   processes already grant, so the bridge widens nothing.
   Amended on 2026-12-28 under ticket 085c7451-9f56-4e3a-a479-7e15aed1a907
   of the metio store: a definition may reserve a probe fact for a role
   with `[:signed-by role path]`, as version 3 of the `feature` process
   does for `:bridge`, and there it counts only when a member signed it.
   A probe asserts only changed values, so a value an outsider had signed
   first stayed the outsider's and the ticket stood still. With `:pulls
   {:reclaim ROLE}`, or `tik probe --reclaim ROLE`, a printed value equal
   to the current one is signed again when a guard of the pinned
   definition reads its path through a positive `[:signed-by ROLE path]`,
   the acting actor is a member of ROLE, the current signer is a member of
   no role that reads the path that way, and the acting actor signed no
   fact a `[:different-person a b]` sets against it.
   - *It is an option that names one role.* An actor may hold several
     roles, and a prober of one must not take over a value printed for
     another, such as the hand-back only the resolver's role may sign.
     ROLE is therefore the role the probe speaks for: a member of
     `:verifier` who names `verifier` signs as the verifier what the probe
     printed for the bridge. An actor outside ROLE is refused before any
     probe runs.
   - *The time of the write is taken from the log.* Reduction orders by
     `(at, id)`, so a write stamped by a clock behind the outsider's event
     would lose to it and be repeated on every run. A probe's fact is
     dated one millisecond after the latest event when the clock is not
     past it.

2. **The bridge signs as its own actor.** Probe facts carry the bridge's
   actor (`github` by default) and `TIK_KEY`, or the pipeline delegate's
   key under `tik backend`, so the log tells a sweep's facts from an
   agent's. Signing as `claude` was declined: the bridge is not an agent
   and must not hold an agent's key.

3. **Change detection polls GraphQL, batched per repository.** The host
   has no public endpoint, so no webhook can reach it.
   - *Conditional REST requests* (`If-None-Match`, where a 304 does not
     count against the rate limit) were declined. The pull request
     resource does not change when its checks finish: on 2026-12-01,
     metio/pasejo#531 kept `updated_at` 18:22:51Z while its last check
     run completed at 18:42:30Z. Seeing checks would take a second
     conditional request per pull request against the head's check
     suites, so 2N requests a sweep where GraphQL needs one per
     repository.
   - *GraphQL* reads head, state, the name of the base branch,
     mergeability (`mergeable`), merge commit, merge-queue entry, the
     rollup state and the number of check runs per state
     (`checkRunCountsByState`). Counts keep the answer small whatever the
     matrix: 316 check runs answered about 930 bytes, and a query of 50
     pull requests answered 44.7 KB and cost 1 point of the 5000-point
     hourly budget (both measured on metio/pasejo on 2026-12-01). A list of check
     contexts was declined because `contexts(first: 100)` cut pasejo's
     316 runs and answered about 20 KB per pull request.
     `mergeStateStatus` was declined: across 67 open pull requests on
     2026-12-24 it showed no conflict that `mergeable` did not, it moves
     with checks and reviews, and it made the query slower.
     The base branch counts because its rules name the required checks: a
     pull request that moves to another base keeps its head and its check
     runs, and the probe can still judge it differently. The head's check
     suites were declined: a fine-grained token gets `FORBIDDEN` for them
     on a private repository (read on 2026-12-26), and no case is known
     that only they would show.
   - *GitHub event subscriptions* (`gh event listen`, gh 2.106.0) push
     pull request state, head and check-suite events over an outbound
     stream. They were declined for now: the feature is a preview,
     subscriptions expire after 24 hours and are limited per account,
     and events missed while disconnected are not replayed, so a poll
     would still be needed to stay correct. A future `--watch` driver
     could use them to trigger a sweep sooner; the poll stays the
     reconciliation.

4. **Cadence and request budget.** GitHub is shared, and the estate's
   polling already strains it, so the source reads it at most once per
   `:min-interval`, which defaults to and may not go below one minute.
   The last read's start is kept in the cursor, so a sweep that comes
   sooner, from any timer or pipeline, reads nothing. The bridge's own
   cadence decides the rest: `tik-bridge@github-metio.timer` runs every
   10 minutes, and a `tik backend` pipeline would use the same
   `:every "PT10M"`. One sweep sends, per repository with watched pull
   requests, ceil(n / 50) GraphQL queries of 1 point each, and no REST
   request. The 29 unsettled tickets with a `pr.url` in the metio store
   on 2026-12-01 fit in one query per repository, so a sweep costs one
   point per such repository, and six sweeps an hour cost six points per
   repository out of 5000. The probes are the larger load: the change
   probes make three or four GitHub calls each (pull request, default
   branch, files) plus a `git fetch`, and run only for a ticket whose
   pull request, mergeability or log changed, at most `:max-probes` (20)
   per sweep. A move of the default branch costs one probe for each pull
   request whose mergeability flipped, and none for the others.
   Conditional REST requests would add requests rather than save them,
   since the pull request resource does not record its checks (above).

5. **The cursor decides when, never what.** It holds, per ticket, a hash
   of the snapshot (the fingerprint), a digest of the ids of the
   ticket's events, the last settled mergeability a probe ran on and the
   role that probe reclaimed facts for (point 1), in a
   file under `$XDG_STATE_HOME/tik/bridge-github/`, one per store. A
   ticket is due when any of them differs. The events count
   because a probe also derives facts from the ticket's own facts:
   whether a review verdict or a CI diagnosis still stands for the
   current head changes with the verdict, without a push.
   - *The digest covers the set of ids.* The newest event by `(at, id)`
     would miss an event synced in later with an older `:at`, and the
     heads would miss a parent stored after its child.
   - *It covers the whole log, credited or not.* Over credited events
     alone, a probe fact that ends up uncredited would make the ticket
     due on every sweep. The cost is that a change of credit without a
     new event on the ticket (a delegation arriving for a verdict already
     stored) does not make it due.
   - *A probed ticket's entry covers the log read before the probe plus
     the events the probe appended.* The probe's own facts do not make
     the ticket due again, and an event stored while the probe ran does.
   - *The events digest is shared.* Amended on 2027-01-02 by ADR 0072:
     every probe that ran also leaves this digest in a record of its own
     per ticket, actor and reclaim role. Events alone do not make a ticket
     due when either the cursor or that record covers them. The
     fingerprint, the mergeability and the role stay with the cursor, so a
     pull request that moved is probed whatever the record says.
   - *Mergeability is compared on its own, and only once settled.* It
     changes when the base moves, which touches nothing else in the
     snapshot. GitHub computes it lazily and answers `UNKNOWN` until then,
     and for good on merged, some closed and some queued pull requests.
     `UNKNOWN` therefore never makes a ticket due and leaves the kept
     answer as it was: `MERGEABLE`, `UNKNOWN`, `CONFLICTING` costs one
     probe, at the last. Keeping a ticket due until GitHub settles was
     declined because it would probe the others on every sweep. An entry
     without a settled answer is due at the first one.
   - *A probe that newly records a fact as `unknown` leaves the settled
     answer out.* The base moved between the snapshot and the probe, so
     the ticket is probed once more. A probe that answers `unknown` every
     time records nothing new the second time, and the ticket rests. The
     rule names no fact, so it repeats nothing of the probe's mapping.
   - *The role is part of the entry.* A sweep without `:reclaim` that ran
     after an outsider's write has covered that event, so setting the
     option alone would never probe the ticket again. Setting it costs one
     probe per watched ticket, and dropping it none. The role is kept per
     ticket and not once per file, because `:max-probes` spreads that
     first round over several sweeps.
   - *Two cases stay open* until the next push, event, flip or
     `tik probe <id>`: a probe that reads `unknown` twice in a row on a
     settled snapshot, and a base that moves away and back between two
     sweeps while the probe recorded the state in between.

   Comparing the snapshot with the ticket's facts instead, with no
   cursor, was declined: it would repeat the probe's mapping from GitHub to facts in
   tik, and every process with a different probe would need its own
   mapping. Keeping the cursor in the store was declined because it is
   not evidence (ADR 0013): losing it costs one probe per ticket, and a
   stale one at worst a change noticed one sweep late.

6. **Discovery is a selection over the store, bounded.** A ticket is
   watched when it is not settled, its `[:pr :url]` matches
   `https://github.com/<owner>/<repo>/pull/<n>`, its owner is one of
   `:owners` (default: the config's `:orgs` and the owners of its
   `:repos`), and its process declares a probe. Other hosts and other
   accounts are skipped and named, so the bridge's token never reads an
   account it was not set up for. A settled ticket drops out of the
   watch and its cursor entry is removed. Bounds: `:max-tickets` 200,
   `:batch` 50 pull requests a query, answers over 1 MiB refused,
   `:max-probes` 20 per sweep, and a `:budget` of five minutes after which
   no probe starts; a probe itself keeps `tik probe`'s ten-minute limit.

7. **Failures are retried by the next sweep.** A failed query (a 403, a
   5xx past the retries, a body that is not JSON or is too large, an
   answer without the repository) and a failed probe are errors: the
   sweep exits 1, and the tickets' cursor entries stay, so they are due
   again. Due tickets are probed in the order of their last attempt, the
   never attempted first, so a ticket whose probe keeps failing cannot
   hold a `:max-probes` slot on every sweep. A 304 is also an error,
   since a POST carries no validator. A pull request GitHub cannot
   resolve counts as `unresolved` without failing the sweep, because one
   ticket's wrong URL must not mask every other failure; its own probe
   fails on the same URL.
   Amended on 2026-12-25 under ticket 6ffd6986 of the metio store: a
   repository GitHub answers with `NOT_FOUND` on the path `repository`
   counts as `unreadable` without failing the sweep. GitHub answers a
   private repository the token cannot see like one that does not exist,
   and one such repository made every sweep exit 1. Its tickets are not
   probed and their cursor entries stay. Any other answer without the
   repository stays an error, and so does a sweep whose every repository
   is unreadable, because a token that sees nothing must not look like a
   quiet sweep. A failed probe is reported on one line by the last lines
   of its stderr, without SLF4J's setup reports.

## Consequences

- The probe runs with the bridge's environment. The metio probes read
  their GitHub token from pasejo, so the bridge's service needs that
  token reachable, or the probes would have to take one from the
  environment.
  Amended on 2026-12-29 under ticket a01ddb50-c6e5-4d4e-8b0b-3ee1e49af9e1
  of the metio store: the probe's environment is the bridge's without the
  variables the bridge reads a secret from, and it names the store (ADR
  0067). A probe takes its token from a secret store or from a variable the
  bridge does not use.
- `--webhook` still serves only Actions deliveries.
- A change that the probe reads but the snapshot does not (the files of
  a pull request, for `pr.skill`) is noticed only together with a head
  change, which is when it changes.
- Falling behind the default branch alone runs no probe: no guard reads
  `pr.behind`, so it is refreshed together with another change.
- A change of the base branch's rules, and two check runs that swap their
  conclusions between two sweeps, leave the snapshot equal. Both are
  noticed only together with another change.
