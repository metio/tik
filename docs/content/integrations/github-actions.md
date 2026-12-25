---
title: GitHub Actions
description: Failed workflow runs as ci-failure tickets, one per failure streak.
tags: [github, ci, bridge, metrics]
---

```sh
tik bridge github --config github.edn           # poll once
tik-server webhook github --config github.edn   # serve workflow_run deliveries
```

`tik bridge github` turns failed GitHub Actions runs into tickets under the
`ci-failure` process. One ticket covers one failure streak: the consecutive
failed runs of one workflow on one branch, from the first failure after a
green run up to the next green run. Further failures attach to the open
ticket as `ci/run/<id>/<attempt>` artifacts, the next green run is
recorded as `forge.green-run`, and a failure after that opens a new ticket.
Cancelled, skipped and neutral runs neither extend nor end a streak.
[GitLab pipelines](/integrations/gitlab-pipelines/) feed the same process
with the same facts, so the metrics below cover both forges.

## Configuration

```clojure
{:repos   ["metio/tik" {:repo "metio/jaas" :branches ["main" "next"]}]
 :orgs    ["metio" "sebhoss"]       ; every non-archived repository, default branch
 :exclude ["metio/scratch"]
 :token   {:env "GITHUB_TOKEN"}     ; or {:command …} / {:file …} / {:credential …}
 :tokens  {"sebhoss" {:command ["pass" "show" "github/sebhoss"]}}
 :api     "https://api.github.com"  ; a GitHub Enterprise Server URL also works
 :actor   "github"
 :actions {:process   :ci-failure
           :lookback  "P14D"        ; streaks with no run newer than this are left alone
           :max-pages 5             ; history pages fetched to find a streak's first run
           :failing   #{"failure" "timed_out" "startup_failure"}
           :green     #{"success"}
           :max-age      "P1D"      ; read every repository in full at least this often
           :reserve      1000       ; stop an owner's sweep below this many requests left
           :min-interval "PT1M"}    ; read GitHub at most this often (PT1M at least)
 :webhook {:secret {:env "GITHUB_WEBHOOK_SECRET"} :port 8787}}
```

Each source is enabled by its block: `:actions` here, and `:pulls`, which
re-runs the probe of every open ticket whose pull request or own events
changed (see [GitHub pull requests](/integrations/github-pull-requests/)).
A token needs read access to Actions and metadata on the repositories it
covers. `:tokens` maps a repository owner to its own token, because a
fine-grained GitHub token is scoped to one resource owner; owners without
an entry use `:token`, then `$GITHUB_TOKEN`. An `:orgs` entry may also name
a user account: its public repositories are listed, plus its private ones
when that owner's token belongs to the user. A failure listing one owner is
reported and skips that owner only.

The bridge actor (`github` by default) must be registered in `actors` with
the key in `TIK_KEY`. The `ci-failure` process's `:bridge` role holds only
the forge bridges (`github`, `gitlab`), so nobody else can open or recover
a streak.

Each ticket records `forge.host`, `forge.repo`, `forge.owner`,
`forge.workflow`, `forge.branch`, `forge.first-run` and `forge.head-sha`,
plus `repo`, the repository's name as a keyword (`:tik`): the value `tik
new` records for a ticket made inside the checkout. A store above many
checkouts therefore shows a repository's CI failures next to its other
tickets (`tik ls --all --where 'fact:repo=:tik'`).

## Polling and webhooks

Both drivers run the same sync and are idempotent, so they can run side by
side and on several replicas. A ticket id hashes the repository id,
workflow, branch and first failed run. A ticket is dated by the creation
time of its first failed run, and each later event by the start time of
the run attempt it records. GitHub never changes either timestamp, whereas
it does rewrite `updated_at` on old runs. Two replicas whose bridges sync
the same history as the same actor therefore write identical events, and a
re-poll writes nothing.

The actor is part of every event, so bridges that sign as different
actors, such as `github` on one machine and `github-mini` on another, write
different events for the same streak, and a ticket has one
`:ticket/create`. Before a bridge creates a streak's ticket it looks the
ticket up by its id: when the store already holds the ticket's create, by
any actor, the bridge writes its facts on that ticket instead of a second
create. Two such bridges that poll before either has seen the other's
ticket still write two creates; every store then refuses the one that
reaches it second, and that bridge joins the other's ticket on its next
poll. Run one bridge actor per store, or give every replica's bridge the
same actor, to keep a store free of refusals.
Time to `:recovered` runs from the first failed run's creation to the
start of the green run.

Run both from `tik-server backend` (`pipelines.edn`):

```clojure
{:pipelines
 [{:id :github-poll    :every "PT10M" :run ["bridge" "github"] :as "github"}
  {:id :github-webhook :watch true    :run ["webhook" "github"]        :as "github"}]}
```

For the webhook, point a repository or organization webhook at the
listener with content type `application/json`, the shared secret, and the
*Workflow runs* event. Deliveries without a valid `X-Hub-Signature-256` are
refused with 401. tik-server hands every other delivery of a completed run
to `tik bridge github --delivery FILE`, one at a time, with the same
config. A delivery only names the workflow; the bridge then reads that
workflow's history from the API, so a lost delivery is repaired by the
next poll.

## Incremental sweeps

A poll reads each repository's newest page of completed runs with the
ETag of the last sweep that synced it. GitHub answers 304 when no run on
that page changed, and a 304 does not count against the token's rate
limit, so a repository where nothing ran costs nothing and is skipped.
Any other answer syncs every active workflow in full. A re-run that
changes a run's conclusion moves the ETag too. Each repository is still
read in full once per `:max-age`, which bounds what an ETag cannot show,
such as a re-run of a run older than the newest 100.

The cursor lives outside the store, at
`$XDG_STATE_HOME/tik/bridge-github/actions-<hash>.edn` (or below
`:state-dir`), one per store. It never decides what is written: a lost,
corrupt or out-of-date cursor, or one written under other `:actions`
settings, makes the next sweep read every repository in full over the
whole `:lookback`, as the first sweep did. A repository whose sync
failed, or met a streak beyond `:max-pages`, is read in full again next
time. A poll that starts within `:min-interval` of the last one that read
GitHub reads nothing.

The bridge keeps the `X-RateLimit-Remaining` every answer reports, per
owner. Once it falls below `:reserve`, or GitHub refuses a request for its
rate limit, the owner's remaining repositories are deferred: each is
printed as `defer <repo>@<branch>`, the sweep exits 1, and the next sweep
reads the least recently checked repositories first. A deferred
repository is never dropped.

A streak whose first run lies beyond `:max-pages` of history is skipped
with a message instead of being opened on a guessed start, because a
guessed start would give replicas different ticket ids.

## Triage

The cause is the one fact the forge cannot supply:

```sh
tik set <id> cause=dependency   # flaky | code | dependency | config | infra | upstream
```

A ticket reaches `:resolved` once it has both a cause and a bridge-signed
green run.

## Metrics

`tik stats` groups any tickets by a fact and derives the counts and the time
from creation to a stage:

```sh
tik stats --by forge.repo --split cause --until :resolved --where 'fact:forge.workflow'
tik stats --by forge.host --until :recovered
tik stats --by forge.repo --format json
```

The columns are the ticket count, how many have not reached the stage, and
the median, 90th-percentile and mean time to reach it. The
`fact:forge.workflow` term restricts the count to CI-failure tickets. Every number is recomputed
from the ticket logs on each run.
