---
title: Dispatch policy
description: Decide from anywhere what each role's dispatcher starts, with signed records a server answers from.
tags: [dispatch, agents, policy]
---

A dispatcher that starts agent sessions for a role needs to know which
tickets to take, in which order and how many at once. `tik dispatch plan`
answers that from a policy the store holds as signed facts, so one write
changes what every dispatcher does next, and none of them keeps settings of
its own.

```sh
tik dispatch plan --role worker --readings readings.edn
tik dispatch why <ticket> --role worker
tik dispatch policy --role worker
```

`plan` starts, wakes and ends nothing. It says what to do, and the caller does
it, for example [`tik dispatch run`](/integrations/agent-sessions/). In direct mode the server answers; on a replica the command pulls first,
since an old copy could start what is already done.

## Putting a policy in force

Import the definition `dispatch-policy` into the store and name the members of
its role `:supervisor`, who sign every record. Then put the policy for every
role in force. Without it nothing starts for any role.

```sh
tik new dispatch-policy --title "dispatch policy: every role"
tik dispatch policy set standing --role every-role --ticket <id> \
  '{:limit 5 :holds-new [:worker]}'
```

A role that needs values of its own gets a ticket of its own. List it in
`:own-policies` as well, so that it stops when its ticket is damaged instead of
falling back to the common values.

```sh
tik new dispatch-policy --title "dispatch policy: worker"
tik dispatch policy set standing --role worker --ticket <id> '{:slots 3}'
tik dispatch policy set standing --role every-role '{:own-policies [:worker]}'
```

A policy in force is a settled ticket: it stands in no inbox and in no default
listing, and its records stay writable.

## Changing it

`set` merges the fields it is given into the record and shows what changes.
`nil` removes a field.

```sh
# only one repository until this evening
tik dispatch policy set override --role worker '{:where ["fact:repo=tik"]}' --for PT6H
# back to the standing values before that
tik dispatch policy end --role worker
# one ticket before every other new start
tik dispatch policy first <ticket> --role worker --for PT8H --note "the release waits for it"
tik dispatch policy first <ticket> --role worker --drop
```

Before anything is signed, the store checks the selectors against the stages,
processes and roles its definitions name, the order, and every bound, and counts
the tickets the policy selects once the record is signed, and for a standing
record under an override also once that ends. A count of none needs
`--allow-empty`. An actor outside the steering role is refused. If somebody else changed the ticket in between, nothing is
signed.

## Fields

| Field | Value | Without it |
|---|---|---|
| `:where` | `:all`, or 1 to 10 [selectors](/cli/reading-a-store/); one match is enough | `:all` |
| `:last` | `:none`, or selectors of tickets to take only when nothing else can start | `:none` |
| `:order` | an order of `tik next --rank`: a name, or a map of its fields | `:finish-first` |
| `:limit` | `:none`, or how many open pull requests a repository may hold | `:none` |
| `:holds-new` | `:none`, or the roles whose new tickets the limit holds back | `:none` |
| `:slots` | 0 to 50 sessions; the cap of the account still applies | the cap |

These belong to the policy for every role, because they say whose turn a ticket
is, whichever role asks:

| Field | Value | Without it |
|---|---|---|
| `:stage-roles` | `:none`, or pairs `[stage role]` for stages that declare no role | `:none` |
| `:begun` | the fact that marks begun work | `[:pr :url]` |
| `:group` | the fact that names the repository | `[:repo]` |
| `:own-policies` | `:none`, or the roles with a policy ticket of their own | `:none` |

Four layers decide field by field, the last that names a field wins: standing of
every role, standing of the role, override of every role, override of the role.
An override lasts at most 31 days. When it ends, the standing values show again,
one signed meanwhile included.

A selector bounds new starts and resumed sessions. A narrower policy or fewer
slots ends no session. A stopped session is resumed before any new ticket
starts, also when its ticket matches `:last`.

## Readings

What only the caller knows is an argument:

```clojure
{:cap 3                                   ; sessions the account may run
 :sessions [{:ticket "<full id>" :id "1a2b3c4d" :state "working" :status "idle"
             :process true
             :started {:heads ["sha256-…"] :request #inst "2027-01-01T10:00:00Z"}}]
 :open {"tik" 4}                          ; open pull requests per repository
 :unstartable {"<full id>" "its repository is archived"}
 :restart ["<full id>"]}                  ; start again although nothing moved
```

`:state` is `working`, `blocked`, `done`, `stopped` or `failed`. `:started`
holds what the caller wrote down when it last started or woke the session: the
heads of the ticket and the `:at` of the request the answer carried. An idle
session is woken only when the heads differ, or once per new request.

Only a member of the role may send readings to a server. The server keeps the
last ones of each member in memory for a day. A reader without readings is
answered over the freshest of them, with the name and the time. An answer to a
dispatcher never uses them.

## The answer

| List | Meaning |
|---|---|
| `:continue` | sessions to wake or resume, in order |
| `:start` | tickets to start, in order |
| `:next` | what more slots would start |
| `:end` | sessions whose ticket settled or waits on another role |
| `:keep` | every other session, with the reason |
| `:held` | every other ticket that waits on the role, with the first rule that holds it |

Each entry names the heads of its ticket. Ask again directly before acting, and
leave a ticket whose heads moved. `:format` is the number of this shape. A tik
that does not know it ends with exit code 69.

Under a `:limit`, readings without `:open` start no new ticket: a missing count
may hide a full repository.

## A policy that stops

A record somebody outside the steering role wrote, a disputed, retracted or
contested one, one that cannot be read, and a second ticket for the same role
take the policy out of force. Nothing starts or wakes then, running sessions go
on, and the answer names the cause, its author and the command that repairs it:

```sh
tik dispatch policy repair --role worker        # sign the last readable values again
tik dispatch policy retire --ticket <id>        # take a second or broken ticket out of use
```

`repair` prints every value it signed. Read them: a restored value may allow more
than one a former member signed after it.

Any registered actor can stop a role this way by writing on its ticket, unless a
[write policy](/cli/administration/) gates them. Nobody outside the steering role
can make a role start more than its policy allows.
