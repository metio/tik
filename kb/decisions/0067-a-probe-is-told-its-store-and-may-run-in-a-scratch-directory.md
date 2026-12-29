---
type: decision
status: proposed
date: 2026-12-29
title: A probe is told its store, never receives a bridge's token, and may run in a scratch directory when its process says so
supersedes: null
---

# ADR 0067: A probe is told its store and may run in a scratch directory

## Decision

**A probe gets the store tik was started for in its environment and none of
the variables a bridge reads a secret from. A definition may declare with
`:probe-cwd :scratch` that its probe needs no checkout. A sweep names what
it could not probe, and fails when this host can run no probe of a kind.**

1. **The store.** The store that was resolved is passed on, never the one
   that was asked for:

   | How tik was started | The probe's environment |
   | --- | --- |
   | `TIK_ROOT` is set, with or without `--store` or `TIK_STORE` | `TIK_ROOT`, absolute; a URL stays as given |
   | a store chosen by `--store` or `TIK_STORE`, on disk or a replica | `TIK_STORE` |
   | direct mode | `TIK_STORE`, `TIK_ACTOR` and `TIK_KEY` of the registry entry the command acts through |
   | a store found from the working directory | `TIK_ROOT`, absolute |
   | a store context of a multi-store backend | both |

   The variable a row does not name is removed. The private directory in
   which direct mode keeps the fetched tickets is never passed on. In direct
   mode the actor and the key come from the entry too, because `--actor` can
   choose another entry than the one the caller's variables belong to, and
   the server answers only for the actor whose key proves the connection.
2. **The token.** `GITHUB_TOKEN`, `GITHUB_WEBHOOK_SECRET`, `GITLAB_TOKEN`,
   `REDMINE_API_KEY` and `ODOO_PASSWORD` leave the environment of every
   probe, and under `bridge github` so does every variable its config names
   with `{:env NAME}`. Nothing else is removed. `GH_TOKEN` stays unless the
   config names it, since `gh` prefers it to `GITHUB_TOKEN` and a caller can
   hand a probe a token of its own that way. `TIK_KEY` is a path to a file
   the probe's account can read anyway. This hides variables and is no
   sandbox.
3. **The declaration.** `:probe-cwd` stands beside `:probe` and is `:repo`,
   the default, or `:scratch`. `tik lint` refuses another value and the key
   without a `:probe`, and a probe whose definition holds another value does
   not run.
4. **The current definition decides.** The key is read where `:probe` is
   read, from `processes/<name>.edn` as it stands, because it describes the
   script that file names. A ticket pinned to an older version therefore
   gains it. Whoever declares it has the duty that the script works without
   a checkout for every version that still has open tickets. `--command`
   ignores the key.
5. **The directory.** Each run gets a new directory with mode 0700 below
   `$XDG_STATE_HOME/tik/probe`, `TMPDIR` names it too, and it is removed
   after success, failure, the timeout and a SIGTERM to tik, without
   following links. The rule is one for the whole process: a ticket that has
   only a declared subject moves from the holder to scratch as well.
6. **What a sweep reports.** Three cases stay apart: a ticket with nothing
   to probe, a ticket whose own `[:repo]` value is refused because it leaves
   the holder, and a need this host or its configuration does not meet. Such
   a need is a repository directory, a scratch directory, a script the
   server serves, or a value of `:probe-cwd` that tik knows. Each cause is
   named with its tickets.
7. **When a sweep fails.** Blocked tickets alone do not fail it. It exits 1
   when a need that blocked one of its tickets is met for no open ticket of
   the store that has that need. Each need is judged against its own tickets
   only: a ticket that runs in the holder says nothing about the clones. A
   direct-mode sweep with `--where` holds only the matching tickets, cannot
   judge the others, and exits 0.

## Context

A store chosen with `--store`, or found from the working directory, never
reached a probe. A bare `tik` in the probe searched upward from the clone
and read another store or none, and the clone of a repository that is itself
a store stopped the search at the wrong one.

A bridge that reads its token from the environment handed it to every probe
it started.

A probe that asks a forge or a server needs no checkout, yet could not run
without one. A client in direct mode holds no store, a repository nobody
cloned was never probed, and `tik probe` counted a ticket whose directory was
missing among those with nothing to probe.

## Rejected alternatives

- **Falling back to a scratch directory when the repository is missing.** A
  probe that reads files would then find none and sign what it concludes
  from that.
- **Reading the key from the definition the ticket pins.** Tickets pinned to
  a version without the key could never gain it and would need a checkout
  until they settle, although the script they run is the current one.
- **Failing a sweep in which every tried ticket is blocked.** A bridge sweep
  tries only the due tickets, and a blocked ticket stays due. One repository
  nobody cloned would then fail the timer on every run.
- **Failing only when no open ticket can be probed at all.** A ticket about
  a host runs in the holder and is never blocked by a missing clone, so one
  such ticket would keep a sweep green with every clone gone.

## Consequences

- A probe that relied on `GITHUB_TOKEN` from the bridge, or from the caller
  of `tik probe`, no longer gets it. It reads a token from a secret store or
  from `GH_TOKEN`.
- A tik that does not know `:probe-cwd` ignores it and asks for the checkout.
- After SIGKILL a scratch directory stays, and a probe that still writes
  while tik is stopped can leave files behind.
- In a store where a single ticket needs a checkout and its directory is
  missing, every sweep exits 1: this host can run no such probe.
