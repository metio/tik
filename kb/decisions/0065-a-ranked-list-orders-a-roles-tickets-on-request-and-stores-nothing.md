---
type: decision
status: proposed
date: 2026-12-28
title: tik next --rank orders the tickets a role could start by named keys with a reason per place, the order and the readings are arguments, and nothing is started or stored
supersedes: null
---

# ADR 0065: A ranked list orders a role's tickets on request and stores nothing

## Decision

`tik next --rank <order> --role :r` answers which ticket a role should
start next. `tik.rank/rank` is a pure function of the open tickets, an
order, the caller's readings and the time. It lives in the porcelain, and
`tik next` without the flag stays the inbox of PLAN section 12.

- **The order is an argument.** It is a closed EDN map of named sort keys,
  compared one after the other, with two presets: `finish-first` and
  `oldest-first`. The facts that mark begun work and name a repository are
  fields of it, so the code knows neither. `tik.rank/check-order` is the
  one check of that map, for whoever supplies it.
- **What the server cannot know is an argument too:** open pull requests
  per repository, slots, running tickets and tickets the caller will not
  start. A missing reading switches off the part that needs it, and the
  answer names the part.
- **Whose turn it is** comes from the first of three sources that gives a
  role: a stage's `:waits-on`, the order's `:stage-roles`, the steps of
  `acts-next`. The last says who may sign, which is not always whose turn
  it is, so an order can correct it. Begun tickets no source gives to a
  role are listed apart, since an order that finishes work first must not
  lose begun work.
- **One old ticket at a time** moves to the front once it has waited
  `:oldest-after`, the role has two slots or more and no running ticket of
  the role is older. Of tickets that began to wait together, the smaller id
  counts as the older, so they take one slot between them.
- **The start of a wait is derived on read.** `tik.next/trail` reads from
  the timeline of the fold which roles and stages a ticket stood at after
  each change, and `tik.next/holding-since` the start of the last unbroken
  run. A server keeps the trail in the warm record of an unsettled ticket,
  under the validity of ADR 0052.
- **In direct mode the server ranks**, through `POST v1/rank`. It is a POST
  because the readings can outgrow a request head, and a route of its own
  because an older server answers an unknown parameter of `GET v1/next`
  with the plain inbox. An older server answers 404, which the client
  reports as too old to rank.

## Context

`tik next` sorts a dispatcher's tickets by the time since anybody's last
event. A bridge fact or a review resets that time, so a ticket with an open
pull request sinks below tickets nobody has started, and work is begun
faster than it is finished.

## Rejected alternatives

- **A weighted score.** Two keys that trade off against each other leave no
  sentence that explains a place. With keys compared in turn, the reason is
  the first key that differs, with both values.
- **A time threshold that lifts every old ticket.** With hundreds of tickets
  past it, all of them would stand above the begun work the order exists
  for. Counting in slots bounds old work to one ticket at a time.
- **Counting open pull requests from the tickets' facts.** They miss pull
  requests without a ticket, and a guard or lens that asked the forge would
  query the world from a derivation.
- **Storing the start of a wait as a fact.** It is derivable, so a stored
  copy would be a second authority.
- **A role that starts tickets in tik.** That is a scheduler; the ranked
  list only sorts and explains.

## Consequences

- A ticket held back behind a full repository or an unsettled upstream has
  no bound on its wait. It is shown with its reason.
- The wait uses the instants events claim, as every duration in tik does. An
  actor who backdates an event can make a ticket look older.
- A wrong `:stage-roles` pair hides a ticket from the right role. Every
  ranked ticket names the source and the stage its turn was read from, so
  the wrong pair can be seen there.
