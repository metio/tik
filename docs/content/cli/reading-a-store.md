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

## The work of one role

```sh
tik waiting --role verifier
tik waiting --role verifier --known sha256-… --wait 25 --edn
```

`tik waiting` lists the open tickets with a stage that declares
`:waits-on` for the role, and a digest of the list. With `--known` it
says `:unchanged true` while the list still has that digest. Against a
server in direct mode, `--wait` has the server hold the answer until the
list changes, for at most 25 seconds, so a loop asks again and again
instead of polling the board:

| Key of a ticket | Meaning |
|---|---|
| `:stages` | The current stages that wait on the role. |
| `:since` | Per stage, the event with which it last became current; nil when time or the role register alone made it so. |
| `:steps` | The `[stage action]` pairs only this role can take. |
| `:inputs` | Per signer, a digest of the events those stages and steps read. |
| `:blocked-by` | The unsettled tickets it depends on. Skip the ticket while there are any; the row changes when they settle. |

`:skipped` names the tickets that do not derive.

The command exits 0 for a list and for an unchanged one, 3 when the
server refuses, and 69 when it cannot be reached or is still deriving its
tickets after a start. It never reports a change it did not see.

A loop that signs as one account for this one role decides as follows
whether a ticket needs a session:

1. Keep the row the session was started for. Drop it as soon as a list
   lacks the ticket, so a ticket that comes back is always new.
2. After the session ended its turn, read the list again without
   `--known`.
3. Start the session again when no row is kept, when the ticket has a
   stage or step the kept row lacks, when `:since` differs for a stage it
   has, or when `:inputs` differs for a signer other than the account.
   Otherwise keep the new digest and wait.
4. A turn that ended with the work undone and nothing signed leaves the
   row as it was, so step 3 does not start it again. Drop every kept row
   now and then, on a slow full pass, to try such work again.

Read the list again whenever a session slot frees, too: a change that
arrived while every slot was taken is not reported twice. An account that
holds several roles must not ignore its own entry of `:inputs`, because
what it signs in one role can be news for another. It compares whole rows
and accepts a needless start.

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
what: every role on the open board, its effective members, and the stages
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
tarball a third party checks with coreutils and `ssh-keygen`, no tik
required. `rederive` is the other half: it checks a bundle and recomputes
what its facts imply under the rules the ticket pinned, at the instant you
ask. See [Evidence](/evidence/).
