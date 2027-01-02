---
title: Reading a store
description: The inbox, the board, explain, selectors, history, and counterfactuals.
tags: [cli, explain, next, board, selectors]
---

Every view here is computed when you ask, so none of them can be stale.

## What should I do?

```sh
tik next --actor alice
tik next --role :triager
tik explain 3184 --actor alice
```

`next` lists first the tickets standing in a stage that waits on one of
your roles, then the steps that advance a main path, and last the escape
hatches: steps toward a stage marked `:stage/escape?`, such as an
abandon. With `--actor` or `--role` the main path is grouped by ticket,
each with its title, its stages and the step you owe next:

```text
Waiting on claude:
  52401764  tik next: an inbox first  [:waiting-on-supervisor]  waits on :supervisor
      next: set [:needs :what] -> :need-answered  (see: kb/runbooks/worker-need-answered.md)
Next on the main path:
  7087c27e  fix the login form  [:scoped]
      next: set [:pr :url] -> :proposed  (+1 more)
  … and 12 more
Escape hatches:
set [:abandoned :reason]                   unlocks 14
    7087c27e -> :abandon-proposed  fix the login form
```

Each group names its first five tickets and then how many more it holds.
Within a section, steps are ranked by how much downstream work each
unlocks, with quiet tickets rising. A step that would replace a fact already settled, such as
offering `:declined` on a request whose decision is `:accepted`, is marked
`(overrides a settled fact)`, names the value it replaces on each ticket,
and ranks after every step that only adds evidence:

```text
set [:outcome :evidence]  (claude, seb)    unlocks 5
    7087c27e -> :delivered  (see: kb/runbooks/request-delivered.md)
set [:handling :reason]  (claude, seb)     unlocks 6  (overrides a settled fact)
    7087c27e -> :declined  replacing [:handling :decision] = :accepted
```

 `explain` is the per-ticket answer: what is missing, whose
signature it needs, and which stages it blocks. See
[Explain](/concepts/explain/) for the model behind them.

## Which ticket should a role start next?

```sh
tik next --rank finish-first --role :worker
tik next --rank order.edn --readings readings.edn --role :worker --format json
```

`tik next` is an inbox. A dispatcher that starts work for a role needs an
order instead, and `--rank` gives it one: the first line is the ticket the
role should start next, and every line ends with the reason for its place.
The command starts nothing and writes nothing.

```text
7087c27e  fix the login form  [:changes-requested]  begun, the next is new
52401764  export as CSV  [:approved]  waits since 2026-03-01T09:00:00Z, the next since 2026-03-04T10:30:00Z
31844c1a  dark mode  [:approved]  last: waits since 2026-03-04T10:30:00Z
held back: 12 no free place in shop (5 open, 0 running, limit 5)
held back: 1 waiting on an unsettled ticket (:depends-on)
```

A ticket is the role's when a current stage declares the role in
`:waits-on`. Where no stage declares one, the order's `:stage-roles`
decide, and after them the roles that can sign the next step. A begun
ticket that none of the three gives to a role is listed on its own,
whichever role you ask for.

### The order

`--rank` takes `finish-first`, `oldest-first` or an EDN file. A file may
start from a named order and replace single fields:

```clojure
{:preset :finish-first
 :limit 5
 :holds-new [:worker]
 :stage-roles [[:conflicting :resolver] [:ci-failing :resolver]]}
```

| Field | Meaning | `finish-first` |
|---|---|---|
| `:keys` | the sort keys, compared one after the other | `[:begun :frees-limit :blocks-others :waited]` |
| `:begun` | the fact that marks begun work | `[:pr :url]` |
| `:group` | the fact that names the repository | `[:repo]` |
| `:oldest-after` | the wait after which one old ticket may move to the front | `"P2D"` |
| `:limit` | how many open pull requests a repository may hold | |
| `:holds-new` | the roles whose new tickets the limit holds back | |
| `:stage-roles` | ordered pairs of a stage and the role whose turn it is there | |

`oldest-first` has only `:keys [:waited]`. The keys mean:

- `:begun`: begun work comes before new work.
- `:frees-limit`: begun work in a repository that has reached its limit comes
  first, because finishing it makes room.
- `:blocks-others`: the ticket that more open tickets `link.depends-on`
  comes first.
- `:waited`: the longest unbroken wait for this role comes first. A new fact
  that leaves the ticket with the role does not restart the wait; leaving
  the role and coming back does.

Tickets that are level in every key are ordered by id.

So that begun work cannot starve old tickets, the ticket that has waited
longest moves to the front once it has waited `:oldest-after`, the role has
two slots or more, and no running ticket of the role is older. At most one
ticket moves per ranking.

### The readings

`--readings` names an EDN file with what only the dispatcher knows. Every
field is optional:

```clojure
{:open {"shop" 5}      ; open pull requests per repository, 0 if not named
 :slots 3              ; sessions the role may run
 :running ["3184a0c2-7c1a-4000-8000-000000000000"]
 :unstartable {"9be6b52c-7c1a-4000-8000-000000000000" "its repository is archived"}}
```

A ticket that runs, waits on an unsettled ticket, is unstartable, or is new
in a full repository is held back with that reason. Places are used up from
the top of the list, so starting any number of tickets from the top stays
within the limit. A missing reading switches off the part that needs it, and
the answer names that part: without `:open`, for example, no limit is
applied.

Pass every ticket you will not start as `:unstartable`, such as one whose
last start failed. A ticket that cannot start and is not named keeps its
place at the top. Pass the new tickets of a repository whose pull requests
you could not count as well: a repository that `:open` does not name counts
as having none, so the limit would not hold them back.

A repository is compared by its name, so `"shop"` in `:open` also counts for
tickets whose fact is the keyword `:shop`.

A dispatcher asks again after every start, because the new session changes
the readings:

```sh
while free_slot && write_readings > readings.edn &&
      id=$(tik next --rank order.edn --readings readings.edn \
             --role :worker --format json | jq -re ".ranked[0].ticket")
do
  start_session "$id"
done
```

EDN and JSON list each ticket held back; the text form counts them per
reason. An unknown field, a wrong type or a role nobody names is refused
before anything is ranked. In direct mode the server ranks, and prints the
same answer.

## The board

```sh
tik ls
tik ls --all --long
tik ls --where 'stage=:blocked and fact:severity=:high and not disputed'
tik search firefox login
```

A selector is space-separated terms, all ANDed, each optionally negated:
`stage=:blocked`, `fact:severity`, `fact:severity=:high`, `actor=seb`,
`waits-on=seb` (a current stage waits on a role seb holds) or
`waits-on=:supervisor` (on that role),
`acts-next=:verifier` (a role that can move the ticket now, declared by a
stage or derived from the facts the next stage still needs) or
`acts-next=seb` (a role seb holds),
`process=change` (the process the ticket was minted against), `disputed`,
`conflicted`, `unsigned`, `derived-from=<hash>`, `~text`. The same grammar
drives `search`, `stats --where`, `notify watch --where` and
`probe --where`, and `tik dupes` reports near-title lookalikes.

`tik ls --format json` prints the board as data, and each row names the roles
its current stages wait on, so one call answers for every role at once:

```sh
tik ls --format json | jq '.[] | select(.["waits-on"] | index("supervisor"))'
```

`waits-on` is sorted, and empty for a settled ticket or one that waits on
nobody.

`waits-on` reads only what a stage declares. A stage that names no role
still has somebody who can move its ticket, and each row says who under
`acts-next`:

| `kind` | Meaning |
|---|---|
| `settled` | The ticket is finished. |
| `declared` | A current stage names the roles in `:waits-on`; `steps` lists them. |
| `derived` | No current stage names a role. `steps` lists, per next stage on the way to settling, the roles whose signature it still needs. |
| `nobody` | No role can act. `waits-for` says why: `time` (a duration has not elapsed), `stage` (another stage has to be reached), `other`, `off-path` or `no-frontier`. |
| `unknown` | The answer could not be derived; `error` holds the reason. |

A step is `{stage, roles, vacant, anyone?}`. `vacant` names the roles of
the step that have no member, so nobody can take it until one is added.
`anyone?` is true when an action open to every actor leads to the stage.
Escape stages such as an abandon never appear as a step, and neither does
re-signing a fact that is already held.

Two limits apply when you pick work by `acts-next`. A `derived` answer
says who may sign the next step, not whose turn it is. And `current` comes
first: a ticket standing at a stage such as `need-asked` or
`waiting-on-supervisor` waits for that need, even when its derived answer
names another role or anyone.

Each row also lists under `blocked-by` the tickets it `link.depends-on`
that are not settled yet. One call therefore answers which tickets a role
may be able to work on now:

```sh
tik ls --format json | jq '.[]
  | select(.["blocked-by"] == [])
  | select(.["acts-next"].steps // [] | any(.roles | index("verifier")))'
```

Against a server, a ticket the listing could not derive is named on
stderr as `skipping <id>: <reason>`, as a local listing names it.

## One ticket

```sh
tik status 3184
tik status 3184 --at 2026-03-01T00:00:00Z
tik log 3184
tik diff 3184 5
```

`status` reports the derived stage, the facts behind it, links, and what is
next. `--at` answers the same question about any past moment by evaluating
that moment. `diff` shows the evidence gained over the last few events.

`tik status <id> --format json` and `--edn` print the same as data. The
ticket's full id stands there under two keys with the same value: `id`, the
key a row of `tik ls` uses, and `ticket`. A filter on `id` therefore reads
both outputs:

```sh
tik ls --format json | jq -r '.[].id'
tik status 3184 --format json | jq -r '.id'
```

## Why, and what if

```sh
tik causal 3184
tik whatif 3184 severity=:low +P2D retract:category
tik debug 3184
```

`causal` names the signed events that made each reached stage true —
including negations and time saying so honestly. `whatif` shows the stage
diff a change would produce and writes nothing. `debug` shows the fixpoint
with its working: every sweep, every guard verdict.

## The roadmap and the wider picture

```sh
tik plan
tik plan roadmap.html
tik roles
tik work week --actor alice
```

`plan` derives the dependency-link roadmap — ready, blocked, done, cyclic,
the critical path, and each item's unlock impact. `roles` shows who gates
what: where roles come from, every role on the open board, its effective members, and the stages
waiting on its signature.

## Sharing what you see

```sh
tik board board.html
tik-server serve --port 8080
tik bundle 3184 --out ticket-3184.tgz
tik rederive ticket-3184.tgz
```

`board` renders the whole store into one dependency-free HTML file you can
mail or archive. `serve` publishes it live, read-only, at `/board`, with
the inbox of every role at `/` and `/tickets.edn`, `/board.edn` and
`/explain/<id>.edn` for tools. `bundle` packs one ticket — events,
signatures, witness marks, the pinned ruleset, and a `verify.sh` — into a
tarball a third party checks with coreutils, OpenSSL 3.5 or later and
`ssh-keygen`, no tik required. `rederive` is the other half: it checks a bundle and recomputes
what its facts imply under the rules the ticket pinned, at the instant you
ask. See [Evidence](/evidence/).
