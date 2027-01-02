---
title: Recording work
description: Creating tickets, asserting facts, attaching evidence, and correcting the record.
tags: [cli, facts, artifacts, corrections]
---

You record evidence. Stages follow.

## Create a ticket

```sh
tik new support-request --title "login fails on Firefox"
```

The ticket pins the process definition's content hash at creation, so it is
judged by the rules it was minted under until somebody deliberately moves
it with `tik reprocess`. In a store whose `actors` file registers an actor, the definition
must be published with `tik process sign` before a ticket can pin it; see
[Published definitions](/cli/administration/#published-definitions).

Created beneath a store, a ticket inherits its context as signed facts:
`repo=<name>` from the enclosing git repository, plus any `.tik-facts.edn`
maps on the way down, nearest winning, with anything explicit beating both.

## Assert facts

```sh
tik set 3184 severity=:high resolution.ref=abc123def456
```

Dotted keys nest, so `parked.reason="waiting on legal"` writes the path
`[:parked :reason]`. Values parse as EDN, and a bare word becomes a
keyword — `severity=high` and `severity=:high` mean the same thing, which
keeps facts out of the swamp of free-form strings.

Links are facts too:

```sh
tik set 3184 link.depends-on=9c21f0a4
```

`tik next` then holds 3184 back while 9c21 is unsettled, and `tik status`
names the blocker.

## Attach evidence

```sh
tik attach 3184 ./crash-repro.sh
tik comment 3184 reproduced on a clean profile, video attached
```

Artifacts are stored by hash. A comment is an artifact too — a text blob
attached by its digest — which is why comments need no event type of their
own.

## Correct the record

Nothing is edited or deleted. Corrections are new events:

```sh
tik set 3184 severity=:critical              # supersedes; history retained
tik retract 3184 resolution.ref --reason "wrong commit"
tik dispute 3184 category --reason "this is billing"
tik dispute 3184 category --withdraw         # take back your own objection
```

A later assertion supersedes an earlier one. A retraction says the claim
should not exist and offers no replacement. A dispute rejects the value
its author saw when they raised it, so only a *different* value answers it. In
every case the stage regresses by derivation — there is no rollback step.

## Signed claims and attestations

```sh
tik attest 3184 {:ci :green}
```

An attestation is a signed claim whose meaning the kernel does not
interpret. Lenses read it, and the `:attested-within` guard checks that a
fresh-enough one exists — a replayed "CI green" from last month is
cryptographically valid and fails that guard honestly.

## Review in one batch

```sh
tik review review.verdict=approved --list
tik review review.verdict=approved
```

A reviewer's queue is mostly signatures over work somebody else already
recorded: a merge commit an agent asserted, a definition nobody has
published yet. `tik review` lists everything that waits on you alone and
signs it after one confirmation, or without asking when you pass `--yes`.

A ticket is offered when every reason its next stage gives is either your
signature on a fact already on record or a fact you pass as `k=v`.
Approving re-asserts each recorded value exactly as it stands, so the
signature names the commit or hash it covers, and the list shows every
value before you confirm. A dry run must show the stage landing and no
reached stage lost, otherwise the ticket is left for a manual `tik set`.
A fact the ticket's process does not declare is ignored, so one verdict
can serve several processes at once.

A guard of alternatives, such as an `:or` whose branches each name the
signatures one kind of ticket needs, is covered by its first branch that
asks only for your signatures and the facts you pass. A branch that needs
a fact nobody recorded, or a passed value other than the one it expects,
keeps the ticket back unless another branch is complete.

Arguments without `=` narrow the batch to a process name, a ticket id
prefix or a pin. `--list --format json` gives every row a `pin` that
names it exactly as shown: `<process>@<hash>` for a definition,
`<id>@<heads>+plan-<digest>` for a ticket, where the digest covers the
stage and every value the row lists. Passed to a later run, a pin selects
its item only while the same facts would still be signed; otherwise
`tik review` says so on stderr and signs nothing for it:

```sh
pin=$(tik review review.verdict=approved --list --format json | jq -r '.tickets[0].pin')
tik review review.verdict=approved --yes "$pin"
```

Against a server in direct mode the server draws the list, and after your
yes the client fetches the listed tickets, checks their signatures and
plans them again. It signs only when every plan is the one you were
shown. There, `--yes` refuses a ticket pin without the plan part, and the
values you pass reach the server when the list is drawn.

Publishing a definition needs a key, given with `--key` or
`TIK_KEY`.

### What a server made of your signatures

In direct mode `tik review` prints a result once the server holds what it
is about. After it has sent your signatures it reads the signed tickets
once more, checks the events that arrived beside yours and derives each
ticket again:

| Line | Meaning |
|---|---|
| `published <process>` | The server stored the definition with your signature. |
| `approved …` | The server holds your signature, and the listed stage is reached. |
| `conflicted …` | Somebody recorded another value for a fact you signed before your signature arrived. The line names both values and who gave them. |
| `signed, but not yet …` | The server holds your signature, and the stage is not reached. The line says what came in between. |
| `not signed …` | The server does not hold your signature. The line gives its reason, and the ticket waits in the next review when nothing else changed. |
| `signed in part …` | It holds some of the facts you signed on the ticket. |
| `signed, result unknown …` | It holds your signature, and what follows from it could not be read or checked. |
| `unknown …` | The state could not be read after the sending, and the server did not confirm that it stored every signature on the ticket. |

`tik review` does not offer a conflicted fact again, because it cannot
know which value you mean. Record it yourself, as the line says, and the
new value replaces both:

```sh
tik set 018f2f6e review.verdict=approved
```

The exit code is the first of these that applies:

| Code | Meaning |
|---|---|
| 69 | The server did not answer, or what became of a ticket is unknown. Look at `tik status` before you sign again. |
| 3 | The server refused something. |
| 1 | A ticket is not approved for another reason, or nothing was signed because the list no longer held. |
| 0 | Every ticket is approved. |

### Choosing what to sign

`tik review --pick` opens the list in the terminal, shows each item and
signs the ones you mark:

```sh
tik review review.verdict=approved --pick
```

| Key | Effect |
|---|---|
| `j` `k`, arrows | move through the list, or scroll an open item |
| Space | mark or unmark the item |
| `a` | mark or unmark every item |
| Enter | open the item on the whole screen, and close it |
| `f` `b`, Page Down, Page Up | scroll the item by a page |
| `s` | show what the marked items sign, and ask |
| `y` `n` | sign, or go back to the list |
| `q`, Ctrl-C | leave, nothing signed |

An item shows what your signature sets, what else waits on you there,
the facts the decision rests on with who recorded them, and every other
fact. Long texts stand in full. A definition shows its whole content,
after what changed since the last published one with the same id.
A process can [choose the order](/authoring/writing-a-definition/#what-a-reviewer-sees).
Control characters and invisible ones are written as escapes such as
`\u001B`, so a recorded text cannot draw on your terminal.

`y` counts once every value you are about to sign has been on the screen,
either in the opened item or in the confirmation, and it signs exactly
the marked items. Each is checked again first. When one changed after it
was shown, nothing is signed and the command exits 1. Against a server
in direct mode the client also asks for the heads of the tickets right
before it submits.

Without a terminal that can move its cursor, with `TERM=dumb`, or below
12 rows and 40 columns, the same list is numbered: `3` shows item 3,
`sign 1 3-5` signs those after a yes, `q` leaves. `--pick` does not go
with `--yes`, `--list`, `--edn` or `--format`. Together with `--batch` it
signs the marked tickets with one delegation.

### One signature for many tickets

A list of forty tickets is forty signatures. `--batch` signs the
tickets with one:

```sh
tik review review.verdict=approved --batch
tik review review.verdict=approved --batch --touch-key ~/.ssh/id_ed25519_sk
```

Your key signs a single delegation on the identity registry. It names
every fact the list sets by the SHA-512 digest of its event, so the one
signature covers the exact tickets, values and instants, and nothing
else. The facts themselves carry no signature. A ticket that changed
after the list was drawn makes the batch sign nothing, because you did
not see its latest event. One delegation names at most 4096 facts; name
processes or tickets to split a longer list. A store whose
`signatures.edn` requires a signature on every event takes no batch. With several identity-registry tickets in the store, pass
`--registry <id>`. Definitions are still signed one by one with your
key. A store with `{:delegation {:require-touch true}}` in `oidc.edn`
also asks for a touch of a security key on the delegation: pass the
`sk-` key `actors` registers for you as `--touch-key` or
`TIK_TOUCH_KEY`, and the batch makes its SSHSIG beside your composite
signature before it stores anything. Without one, or with a key that is
not a security key, the batch writes nothing. `tik verify` credits the
facts to you as described under
[Store administration](/cli/administration/).

## Derive facts from the world

```sh
tik probe 3184
```

A probe is any executable that prints `key=value` lines. It runs with its
working directory in the ticket's `[:repo]` repository, and changed values
land as ordinary signed facts, so a ticket regresses on its own when
reality does. A probe has ten
minutes and 1 MiB of output: past the deadline it and every process it
started are killed and the probe counts as failed, and longer output is
refused rather than cut. Scope scripts and population commands get the same
ten minutes.

The probe's environment is the one `tik probe` was started with, and these
variables:

| Variable | Value |
| --- | --- |
| `TIK_TICKET` | The ticket's id. |
| `TIK_REPO` | The `[:repo]` value, when the ticket has one. |
| `TIK_SUBJECT` | The subject, when the process declares a `:subject` and the ticket carries it. |
| `TIK_FACT_<PATH>` | Every present fact, `[:candidate :repo]` as `TIK_FACT_CANDIDATE__REPO`. One repository can therefore hold many subjects: a package, tenant, or workload per ticket. |
| `TIK_STORE` or `TIK_ROOT` | The store tik was started for, so a `tik` in the probe reads the same one: `TIK_STORE` for a store chosen by name, an absolute `TIK_ROOT` for any other. The one that is not set is removed. In a multi-store backend both are set. |
| `TIK_ACTOR`, `TIK_KEY` | As you exported them. In direct mode, the actor and key of the registry entry the command acts through. |
| `TMPDIR` | The scratch directory, for a probe that runs in one. |

`GITHUB_TOKEN`, `GITHUB_WEBHOOK_SECRET`, `GITLAB_TOKEN`, `REDMINE_API_KEY` and
`ODOO_PASSWORD` are removed, because a bridge reads its own secret from them.
Give a probe that calls `gh` its token in `GH_TOKEN`, or let it read one from a
secret store. This hides variables and is no sandbox: a probe runs as your
account and can read what you can.

### Probe without a checkout

A probe that asks a forge or a server reads nothing from a checkout. Its
process can say so:

```clojure
{:process/id :release
 :probe "probes/release.sh"
 :probe-cwd :scratch                 ; default :repo, the ticket's repository
 ...}
```

Each run then gets a new, empty directory below `$XDG_STATE_HOME/tik/probe`
that only your account can enter. `TMPDIR` names it as well, and it is removed
when the probe ends. The ticket's repository directory may be missing, while
its `[:repo]` value must still be a relative path below the store's holder. A
ticket that has only a declared subject runs there too.

`tik probe` reads `:probe-cwd` from the definition in `processes/` as it stands
now, like `:probe`, so it also applies to tickets that pin an older version.
Before you declare it, make sure the script works without a checkout for every
version that still has open tickets. `--command` ignores the key, and `tik
lint` refuses any other value and the key without a `:probe`.

A `tik` that is killed with SIGKILL leaves the directory behind, and a probe
that is still writing while `tik` is being stopped can leave files in it. On
macOS a bare `mktemp` ignores `TMPDIR`, so name the directory there:
`mktemp "$TMPDIR/out.XXXXXX"`.

### Sweep the store

Without an id, `tik probe` sweeps every open ticket that has a repository or
a declared subject. The summary counts the probes that ran, those that failed,
the tickets that were blocked and those with nothing to probe. A blocked ticket
is also named with its cause:

- Its `[:repo]` value is absolute or leaves the store's holder. The fact needs
  a correction.
- This host or its configuration lacks something: the repository directory,
  a scratch directory, the script on the server in direct mode, or a valid
  `:probe-cwd`. One line per cause lists the tickets.

A blocked ticket does not fail the sweep, and neither does a failed probe. The
sweep exits 1 when what blocked a ticket is missing for every open ticket of the
store that needs it, for example when no repository directory is there at all.
In direct mode a sweep with `--where` fetches only the matching tickets, so it
names the causes and exits 0. With an id, `tik probe` exits 1 whenever that
ticket's probe did not run or failed.

One probe runs at a time in a repository directory, since probes may fetch into
it. Another one waits up to a minute for it, and its ticket then counts as
blocked. Probes in different directories, and those with `:probe-cwd
:scratch`, do not wait for each other.

With an id, `--edn` or `--format json` prints the result as one map: the
`:outcome` (`:ran`, `:blocked`, `:unprobeable` or `:failed`), the `:facts` that
changed, those `:reclaimed`, the stages `:gained`, and the `:reason` or
`:problem` of a probe that did not run. A sweep has no such answer and refuses
both options.

`--where` narrows that sweep to the tickets a selector picks, in the grammar
of `tik ls --where` (see [Reading a store](/cli/reading-a-store/)):

```sh
tik probe --where 'process=tls-chain'
tik probe --where 'fact:tls.subject and not stage=:parked'
```

Only the matching tickets' probes run, so a schedule for one process makes no
GitHub lookups for another. Settled tickets stay out of the sweep, as without
`--where`. A selector that matches nothing prints `no ticket matches --where
…` and exits 0. A blank selector is refused, since it would match every
ticket, and so is a selector together with an id.

### Probe from several replicas

A derived fact claims the time at which `tik probe` started. Two machines that
probe the same ticket on a schedule then write two events for one observation.
Give both runs the same instant and they write the same event, which a sync
keeps once:

```sh
tik probe --at 2026-08-03T10:00:00Z
tik probe --period 2026-W32
```

`--period` takes the labels of `tik recur` and stands for the first instant of
the period. When the ticket already holds a later event, the fact claims the
millisecond after that event instead. Both machines need the same log, the same
`--actor` and the same answer from the probe.

A backend pipeline that runs `probe` on an `:every` interval needs neither
option: the backend passes `--at` with the start of the interval, counted from
1970-01-01T00:00Z. A `:period` on the pipeline, or an `--at` or `--period` in
its `:run`, replaces that.

### Ask the server for a probe

In [direct mode](/decisions/0062-a-client-in-direct-server-mode-keeps-no-ticket-data-and-trusts-the-servers-derivation/), `--server` has the
server probe the ticket instead of this host:

```sh
tik probe 3184 --server
```

Use it when something changed outside the ticket, such as a finished check, or
when the process counts a fact only from the server's own actor. The facts are
signed by the actor of the server's pipeline, never in your name. The server
probes only tickets that one of its pipelines
[probes on change](/integrations/local-service/#probes-on-change-and-on-request)
and refuses the others with the reason. The command waits up to two minutes
and prints the changed facts and the stages gained. Its lines leave out the
repository a local run names, and the last one names the server.

Once the server took the request, the probe may run and sign facts whatever
happens to the connection. The command therefore keeps asking when the server
cannot be reached or answers with an error, and exits with 75 when it learned no
outcome. `tik status` shows the facts that were signed. Asking again is safe.

| Exit code | Meaning |
| --- | --- |
| 0 | The probe ran. |
| 1 | The probe was blocked, failed, or the ticket has nothing to probe. |
| 3 | The server refused the request, and nothing was queued. |
| 69 | The server could not be reached or did not accept the connection's key, and nothing was queued. |
| 75 | The outcome is unknown: the probe still waits or runs, the server restarted and forgot the request, or its answers did not arrive. |

`--server` needs an id and is refused with `--where`, `--command`, `--reclaim`,
`--at` and `--period`, and for a store that is not in direct mode.

### Take back a fact somebody else signed

A process can trust a fact only from a role, with a guard such as
`[:signed-by :bridge [:result :standing]]`. If an actor outside that role
signs the value first, the fact does not count, and a probe that reads the
same value writes nothing, because nothing changed. `--reclaim` names the
role the probe speaks for and signs such a value again:

```sh
tik probe 3184 --actor github --reclaim bridge
```

A printed value equal to the current one is signed again when all of these
hold:

- The process the ticket pins trusts the fact from that role, through a
  `[:signed-by …]` that is not negated.
- You are a member of the role on that ticket. The role register or
  `roles.edn` decides, and the process where neither names the role.
- Whoever signed the current value holds none of the roles the process
  trusts for the fact. What a maintainer signed stays the maintainer's when
  the process accepts the fact from the maintainer too.
- You did not sign the fact that a `[:different-person a b]` guard sets
  against it, so one actor never ends up with both.

A reclaimed fact is printed with `(reclaimed for :bridge)` and counted like
every other derived fact, and a second run writes nothing.

An actor who is not a member of the role is refused before any probe runs,
and so is a role that neither the store nor the process of a selected
ticket names. In a sweep over tickets of several processes it is enough to
be a member on one; the others are probed and reclaim nothing. A sweep that
selects no ticket is refused only when the store names the role without
you.

Name only the role whose facts the probe reports. A member of `verifier` who
passes `--reclaim verifier` signs as the verifier what the probe printed for
the bridge.

## Recurring and bulk work

```sh
tik recur weekly-review --period 2026-W32
tik rollout dependency-audit --parent-title "Q3 audit"
```

`recur` mints this period's ticket exactly once: it creates only when no
ticket already carries that period label. The schedule lives outside the
log — run it from cron or a timer — and tik derives whether the period
exists yet. `rollout` creates one ticket per member of a population, wired to
a parent by link facts, so the parent is a checklist whose checkmarks derive
from each child's evidence. The members are the git repositories under the
store, or the hosts, products or tenants of a
[declared population](#populations-without-git). Re-runs create tickets only
for members without one, so scheduling `rollout` keeps the checklist current
as members appear. A scheduled run takes `--period` (the labels `recur`
reads) or `--at`: the ticket ids and every claimed instant then follow from
the process, the member, the actor, and the period, and two replicas
running the same rollout write identical events.

## Standing rules

A rule that every repository of a kind must satisfy, such as "every Go
module has a README", is a process run per repository. The process's
`:scope` selects the population and its `:probe` observes the evidence:

```clojure
{:process/id :readme-present
 :scope "probes/go-module.sh"     ; test -f go.mod
 :probe "probes/readme.sh"        ; prints readme=:present or readme=:absent
 :process/facts {[:readme] [:enum :present :absent]}
 :process/stages
 [{:stage/id :tracked :guards []}
  {:stage/id :holds :after [:tracked]
   :guards [[:fact= [:readme] :present]]}
  {:stage/id :retired :after [:tracked] :stage/sticky? true
   :guards [[:fact [:population :left]]]}]
 ...}
```

`rollout` asks the scope once per repository, with the working directory in
that repository and `TIK_REPO` set: exit 0 includes it, exit 1 leaves it out,
and any other exit is reported and leaves that repository out of the run with
exit code 1. `--scope` replaces the definition's scope for one run. Scheduling
`rollout --period …` and `probe` keeps the rule current: a repository that
joins the population gets its own ticket and starts short of `:holds`, and a
compliant repository falls back from `:holds` when its probe observes the
README gone, since `:holds` is not sticky. `tik status <parent>` counts the
children per stage, and `--links holds` lists the compliant ones.

A repository that is deleted, or that the scope now answers 1 for, has left
the population. `rollout` lists such tickets on every run, and with
`--retire` it records a signed `[:population :left]` fact naming the reason,
`repository absent` or `outside the scope`. The `:retired` stage above turns
that fact into a sticky terminal stage, which settles the ticket: the inbox
and probe sweeps leave it alone, and its history stays in the log. A
repository that comes back gets a fresh ticket, and the parent's link points
at it. An unanswered scope check never retires anything. Retiring is a
separate flag because a checkout that lacks some repositories looks exactly
like a store whose repositories were deleted, so a scheduled run passes
`--retire` only where the checkout is complete.

### Populations without git

A rollout's members do not have to be git repositories. Declare a population
in `populations.edn` in the store root, beside `actors`, and name it with
`--population`, or with `:population` in the definition:

```clojure
{:products {:list ["klimpi" "cloud-portal" "Sales training"
                   {:subject "aro" :dir "aro"}]}
 :repos    {:command "aro list | cut -f1,4"}
 :staging  {:command "netbox-hosts --cluster staging"}}
```

A `:list` names its members directly, as strings or as maps of `:subject` and
an optional `:dir`. A `:command` runs in the directory that holds the store and
prints one member per line, as `subject` or `subject<TAB>dir`. A command that
fails stops the rollout before anything is written, so `--retire` never acts on
a population nobody could read.

The definition's `:subject` names the fact each child carries, such as
`:host` or `[:project]`; it defaults to `[:project]` for a population and
`[:repo]` for the git walk. A member whose directory lies below the store's
holder also gets `[:repo]`, so its probe runs there. A member without a
directory is probed from the holder, with `TIK_SUBJECT` naming it, and with
`:probe-cwd :scratch` every member is probed in a scratch directory. A member
whose directory is missing or outside the holder is reported and left out of
the run, and `rollout` exits 1.

```clojure
{:process/id :host-patch
 :subject :host
 :population :staging
 :probe "probes/kernel-version.sh"   ; reads $TIK_SUBJECT
 ...}
```

`tik rollout host-patch --period 2026-W47` then mints one ticket per host of
the staging cluster. A member that drops out of the population is reported
as `no longer in population staging`, and `--retire` records it.

### Rollouts against a server in direct mode

`rollout` and `recur` run on your host and sign with your key, over the
tickets the server holds. The server stores the new tickets, and both verbs
report a ticket only once it is stored.

- **The population** comes from the `populations.edn` in the server's store
  root. Every actor who can read the store can read that file, so keep
  secrets out of it.
- **Your working directory** stands in for the directory that holds the store.
  A member's `:dir` lies below it, and without a population the members are the
  git repositories below it.
- **A `:command` and a `:scope`** run only as a script the server serves from
  the `probes/` directory of its store. A `:command` may pass plain arguments:
  `sh .tik/probes/hosts.sh staging` and `probes/hosts.sh staging` both run
  `probes/hosts.sh`. Put a pipeline such as `aro list | cut -f1,4` into a
  script there. `--scope` on the command line runs as you give it.
- **`--retire`** needs a declared population, because the repositories below
  whatever directory you stand in do not say who belongs.
- **Definitions**, `track` included, must be archived on the server.
  `tik process sign <name>` publishes one.

Pass `--period` or `--at` from a scheduler. Two clients that run the same
rollout at once then write identical events, and a run that was cut short is
completed by running it again with the same label.
