---
title: GitHub pull requests
description: "Open tickets follow their pull requests: a change to the pull request or to the ticket's own events re-runs the ticket's probe."
tags: [github, bridge, probe, notify]
---

```sh
tik bridge github --config github.edn   # one sweep: Actions and pull requests
```

With a `:pulls` block, `tik bridge github` watches the pull request of
every unsettled ticket that records one as `pr.url`. When the pull request
changes (a push, a check finishing, a conflict with the base branch appearing or
going away, entering or leaving the merge queue, merging, closing), the bridge re-runs the ticket's own process probe, the same
one `tik probe <id>` runs. The probe reads GitHub and asserts what
changed as facts signed by the bridge actor, the ticket's stages derive
from them, and `tik-server notify` pushes a hint of the stage change to whoever
subscribed. Waiting for a pull request to pass its checks or merge then
needs no loop against GitHub:

```sh
tik-server notify watch --store metio --where 'fact:pr.url'   # one JSON hint per stage change
tik-server notify watch --store metio --where 'fact:pr.url' --facts merge.queue
                                                      # ... and per change of merge.queue
tik status <id>                                       # re-derive before acting on a hint
```

A fact the probe records without moving a stage, such as the pull request
entering or leaving the merge queue, reaches a subscriber that names it
with `--facts` (see [Claude Code](/integrations/claude-code/)).

A fact claims the start of the `:min-interval` window its sweep began in, or
the millisecond after the ticket's latest event when that is later. Two bridges
with the same actor that read GitHub in one window therefore write the same
events.

## Committing what the bridge wrote

The probes' facts are events in the store. In a store that lives in git,
a `:git` block makes the bridge commit the files it wrote at the end of
each sweep, and push them with `:push true`, so other clones see the
facts without anybody committing them by hand:

```clojure
{:orgs  ["metio"]
 :pulls {}
 :git   {:push         true                  ; default false: commit only
         :remote       "origin"              ; the default
         :branch       "main"                ; the default; another checked-out branch defers
         :lock         "claude-loops.lock"   ; in the git directory; default tik-bridge.lock
         :lock-timeout 120                   ; seconds to wait for the lock
         :max-paths    2000}}                ; files per commit; the rest wait for the next sweep
```

- The commit names only the files the sweep wrote: each event, its
  signature sidecars and the archived definition a new ticket pins. Files
  others left in the working tree are not staged, and a change somebody
  else staged stays staged and out of the commit. The message names the
  tickets; git adds the sign-off and signs the commit as its own config
  says.
- Everything runs under an exclusive lock on `:lock`, so the bridge
  never commits, fetches or rebases in the middle of somebody else's
  commit. Where the `flock` program is on the PATH, the lock is an
  flock(2) held by it, the same lock a shell script takes with
  `flock .git/<name>`. Where it is not, as on macOS, the bridge holds a
  file lock itself; macOS makes flock(2) and that lock exclude each
  other, so a script holding `.git/<name>` through flock(2) is still
  waited for. Either lock ends with the bridge: the file lock at once,
  and the flock(2) holder, which watches the bridge's process, within
  about two seconds, even after a SIGKILL. A lock file left behind by a
  process that died blocks nobody.
- With `:push true` the bridge fetches, rebases onto the remote branch
  and pushes whenever the branch holds commits the remote lacks. A
  working tree with tracked changes that are not the bridge's defers the
  push rather than stashing them.
- Nothing is lost on a failure. A lock that is not free in time, or
  another branch checked out, defers the commit: the paths are kept in
  `$XDG_STATE_HOME/tik/bridge-github/commit-*.edn` and the next sweep
  commits them. A failed push leaves the commit on the branch, and the
  next sweep pushes it, also when it wrote nothing. A failed commit or
  push counts as an error, so the sweep exits 1; a deferral does not.
- `:git` applies to `bridge github`, `bridge gitlab`, `bridge redmine`
  and `bridge odoo` polls; a webhook delivery commits nothing. A SQLite store
  refuses the block, and a store outside git reports the failure each
  sweep.

The commit and push run as the user the bridge runs as: a systemd unit
needs the SSH agent (or whatever signs commits and reaches the remote) in
its environment, and a git configuration that signs commits with a key it
cannot reach makes every commit fail.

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
          :reclaim     :bridge          ; default none: the role whose facts the probes take back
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

With `:reclaim`, the probes sign a value again that reads as before but was
signed by an actor the process does not trust for it, as
`tik probe --reclaim` does (see [Recording work](/cli/recording-work/)). Name
the role the probes speak for, which is the bridge's own: a bridge whose
actor also holds `:verifier` and sets `:reclaim :verifier` signs as the
verifier what the probe printed for the bridge. The `probed` line marks such
a fact with `(reclaimed)`.

## How a change is noticed

One GraphQL query per repository reads up to `:batch` pull requests:
head commit, state, base branch, mergeability, merge commit, merge-queue
entry, check rollup and the number of check runs in each state. A pull
request with 316 check runs answers about 930 bytes, and a query costs one point of the 5000-point
hourly GraphQL budget. Answers over 1 MiB are refused.

The bridge keeps, per ticket, a fingerprint of the pull request, a
digest of the ticket's event ids and GitHub's last settled mergeability
in a cursor outside the store, one file
per store under `$XDG_STATE_HOME/tik/bridge-github/` (or `:state-dir`). A
ticket has its probe run when any of them differs, or when the cursor does not
know it. An event on the ticket is enough because a probe may derive
facts from the ticket's own facts: a review verdict reaches the fact that
says it stands for the current head on the next sweep that reads GitHub,
without a push. The facts a probe records do not make its ticket due
again, and an event stored while the probe runs does. A verdict that
becomes credited without a new event on its ticket, for example through
a delegation that arrives later, waits for the ticket's next event or
pull request change.

Events that another probe by the same actor for the same role already read do
not run it again, whether that was a `tik probe` or a pipeline that
[probes on change](/integrations/local-service/#probes-on-change-and-on-request).
A change of the pull request always does.

A pull request can start to conflict without a push, because its base
branch moved. GitHub then answers `UNKNOWN` until it has computed the
mergeability again, and `UNKNOWN` alone runs no probe: the ticket is
probed once GitHub answers `MERGEABLE` or `CONFLICTING` and that differs
from the answer the last probe ran on. A conflict is therefore usually
noticed within two sweeps, and later when `:max-probes` defers the ticket.
When a probe newly records a fact as `unknown` although GitHub had
settled, the ticket is probed once more. Falling behind the base branch
without a conflict runs no probe.

A pull request that moves to another base branch is probed on the next
sweep, because that branch may require other checks. A change of the
rules of the same base branch is noticed only together with another change.

When more than `:max-probes` tickets are due, those never probed go
first, then those whose last attempt is oldest, so a ticket whose probe
is blocked or keeps failing does not hold up the others.

The cursor also holds the role each ticket's last probe reclaimed facts for.
Setting `:reclaim`, or naming another role, therefore probes every watched
ticket once, over several sweeps when they exceed `:max-probes`, and takes
back what was signed before the setting. A change of membership makes no
ticket due: after a member leaves the role, the facts it signed are taken
back at the ticket's next event or pull request change, or by
`tik probe --reclaim`.

Deleting the cursor costs one probe per watched ticket, and so does an
entry that holds no digest or, once GitHub has settled, no mergeability.
The cursor never decides a stage: the probe's facts do.

GitHub is read at most once per `:min-interval`, one minute at least,
however often the bridge runs: a sweep that starts sooner after the last
read reads nothing and reports `:rested`. A sweep sends one query per
repository and 50 pull requests, and no other request; only the probes
of changed tickets call GitHub beyond that.

Pull requests are only polled; `tik-server webhook github` serves Actions
deliveries and nothing else. Run the sweep from a timer or a `tik-server backend` pipeline:

```clojure
{:pipelines
 [{:id :github-poll :every "PT10M" :run ["bridge" "github"] :as "github"}]}
```

## Failures

- With a `:reclaim` role the bridge's actor is no member of, the bridge
  refuses to run its probes and exits 1. So it does when neither the store
  nor the process of a watched ticket names the role, when `:reclaim` is not
  a keyword, and when it stands beside `:pulls` instead of in it.
- A repository whose query fails (a 403, a 5xx past the retries, a body
  that is not JSON or exceeds 1 MiB, an answer without the repository)
  is reported, its tickets are not probed, and the sweep exits 1. A 304
  is a failure too: the query is a POST and carries no validator.
- A repository GitHub cannot resolve is reported as `unreadable`, with the
  number of watched tickets that wait on it, and skipped without failing
  the sweep. GitHub gives the same answer for a repository the token cannot
  see and for one that does not exist. The line repeats on every sweep until
  the token gains access or the tickets settle; their cursor entries are kept.
- When every repository a sweep reads is unreadable, the sweep exits 1: the
  token has probably lost its access.
- A ticket whose probe this host cannot run is counted as `:blocked` and
  named with the cause, such as a missing repository directory, and the
  sweep prints `github sweep incomplete`. It exits 1 only when the cause
  blocks every open ticket of the store it can block, watched or not.
- A ticket with neither a `[:repo]` fact nor its process's `:subject` has
  nothing to probe. It is counted as `:unprobeable` and leaves the sweep
  complete.
- A failing probe is reported and the sweep exits 1. Its cursor entry is
  left as it was, so the next sweep runs it again. The report is one line,
  `exited <n> — <cause>`: the last three non-empty lines the probe wrote to
  stderr, joined with ` | ` and cut to 400 characters. SLF4J's reports about
  its own setup are left out.
- A pull request GitHub cannot resolve (a wrong number, or one the token
  cannot see) is reported as `unresolved` without failing the sweep.
- Past `:max-probes` or the `:budget`, the remaining tickets are deferred
  to the next sweep.

The probe runs with the bridge's `TIK_KEY` and actor, in the ticket's
repository below the store holder or in a scratch directory, with the
environment `tik probe` gives it (see [Recording work](/cli/recording-work/)).
It does not receive the bridge's token: `GITHUB_TOKEN` and every variable the
config names with `{:env …}` are removed. A probe that asks GitHub reads a token
of its own from a secret store, or from a variable the bridge does not use,
which for `gh` is `GH_TOKEN`.
