---
title: GitHub pull requests
description: "Open tickets follow their pull requests: a changed pull request re-runs the ticket's own probe."
tags: [github, bridge, probe, notify]
---

```sh
tik bridge github --config github.edn   # one sweep: Actions and pull requests
```

With a `:pulls` block, `tik bridge github` watches the pull request of
every unsettled ticket that records one as `pr.url`. When the pull request
changes (a push, a check finishing, entering or leaving the merge queue,
merging, closing), the bridge re-runs the ticket's own process probe, the
same one `tik probe <id>` runs. The probe reads GitHub and asserts what
changed as facts signed by the bridge actor, the ticket's stages derive
from them, and `tik notify` pushes a hint of the stage change to whoever
subscribed. Waiting for a pull request to pass its checks or merge then
needs no loop against GitHub:

```sh
tik notify watch --store metio --where 'fact:pr.url'   # one JSON hint per stage change
tik status <id>                                       # re-derive before acting on a hint
```

## Configuration

```clojure
{:orgs   ["metio"]
 :actor  "github"
 :pulls  {:owners      ["metio"]        ; default: the :orgs and the owners of :repos
          :max-tickets 200              ; tickets watched per sweep
          :max-probes  20               ; probes started per sweep
          :batch       50               ; pull requests per GraphQL query
          :budget      "PT5M"           ; no probe starts after this much of a sweep
          :min-interval "PT1M"          ; GitHub is read at most this often (PT1M at least)
          :state-dir   "~/.local/state/tik/bridge-github"}}
```

`:pulls {}` alone enables the source with these defaults, and `:actions`
may sit beside it. The token is the one `:tokens`, `:token` or
`$GITHUB_TOKEN` gives the pull request's owner, and needs read access to
pull requests and commit statuses.

A ticket is watched when it is not settled, records a `pr.url` of the form
`https://github.com/<owner>/<repo>/pull/<n>`, its owner is one of
`:owners`, and its process declares a `:probe`. Each skipped ticket is
named with the reason on every sweep: another host, an owner outside
`:owners` (the bridge reads no account it was not set up for), or a
process without a probe. A ticket leaves the watch when it settles, for
example on reaching a sticky `merged` stage with nothing after it.

## How a change is noticed

One GraphQL query per repository reads up to `:batch` pull requests:
head commit, state, merge commit, merge-queue entry, check rollup and the
number of check runs in each state. A pull request with 316 check runs
answers about 930 bytes, and a query costs one point of the 5000-point
hourly GraphQL budget. Answers over 1 MiB are refused.

The bridge keeps a fingerprint of each ticket's last read in a cursor
outside the store, one file per store under
`$XDG_STATE_HOME/tik/bridge-github/` (or `:state-dir`). A ticket whose
fingerprint differs, or that the cursor does not know, has its probe run.
Deleting the cursor costs one probe per watched ticket. The cursor never
decides a stage: the probe's facts do.

GitHub is read at most once per `:min-interval`, one minute at least,
however often the bridge runs: a sweep that starts sooner after the last
read reads nothing and reports `:rested`. A sweep sends one query per
repository and 50 pull requests, and no other request; only the probes
of changed tickets call GitHub beyond that.

Pull requests are only polled; `--webhook` serves Actions deliveries and
nothing else. Run the sweep from a timer or a `tik backend` pipeline:

```clojure
{:pipelines
 [{:id :github-poll :every "PT10M" :run ["bridge" "github"] :as "github"}]}
```

## Failures

- A repository whose query fails (a 403, a 5xx past the retries, a body
  that is not JSON or exceeds 1 MiB, an answer without the repository)
  is reported, its tickets are not probed, and the sweep exits 1. A 304
  is a failure too: the query is a POST and carries no validator.
- A failing probe is reported and the sweep exits 1. Its cursor entry is
  left as it was, so the next sweep runs it again.
- A pull request GitHub cannot resolve (a wrong number, or one the token
  cannot see) is reported as `unresolved` without failing the sweep.
- Past `:max-probes` or the `:budget`, the remaining tickets are deferred
  to the next sweep.

The probe runs with the bridge's `TIK_KEY` and actor, in the ticket's
repository below the store holder, with the environment `tik probe` gives
it. A probe that reads its own GitHub token, as the metio change probes
do, needs that token reachable from the bridge's environment.
