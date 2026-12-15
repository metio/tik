---
title: Upgrading
description: What an operator has to do when a release changes how tik is run.
tags: [upgrade, operations]
---

Releases that need nothing from you have no entry here; the release notes
list every change.

## tik and tik-server

The release that ships `tik-server` splits tik into two binaries from one
commit (ADR 0048). `tik` is the command line and listens on nothing;
`tik-server` runs everything that listens or holds connections for others:

| Before | After |
| --- | --- |
| `tik serve …` | `tik-server serve …` |
| `tik mcp` | `tik-server mcp` |
| `tik backend …` | `tik-server backend …` |
| `tik notify …` | `tik-server notify …` |
| `tik bridge github --webhook …` | `tik-server webhook github …` |
| `tik rederive --serve …` | `tik-server rederive …` |

`tik notify desktop` stays `tik notify desktop`. Install both binaries
from the same release, beside each other or both on `PATH`: `tik-server`
starts `tik` for every write and pipeline run, reads `tik version --edn`
before it starts, and refuses a `tik` of another build. A backend whose
configuration names an `:exec` runs that command, which must print the
same build. The container image's entry point is `tik-server`, and `tik`
sits beside it on `PATH`.

Until the first release after 2027-03-31, `tik` still runs the old forms
through `tik-server`: it says on stderr where the verb went, runs
`tik-server` with its own input and output and exits with its code.
After that `tik` no longer knows them. Change systemd units, scripts and MCP
client configurations to the `tik-server` forms before then:

```sh
grep -rn 'tik \(serve\|mcp\|backend\|notify\)' ~/.config/systemd/user ~/.local/scripts
```

`tik-server webhook github` hands every delivery whose signature holds to
`tik bridge github --delivery FILE`, which needs the same `github.edn`.

## Composite keys for every write

Every write signs its event with a composite key (ML-DSA-87 and ECDSA
P-384), and a write without one is refused, as is a write whose `TIK_KEY`
or `--key` names an OpenSSH key. Before upgrading, give every actor that
writes a composite key and register it for `tik-event`:

```sh
tik key generate ~/.config/tik/key > key.pub
tik actor add alice key.pub --namespaces tik-event
```

Then point `TIK_KEY` at the new key. Keep the OpenSSH key for `tik
process sign`, `tik witness` and `tik sign`, which take it from `--key`.
A multi-store backend refuses to start a store whose `:key` is not a
composite key that store's `actors` grants its actor with `tik-event`.

`tik import` refuses a bundle unless every event it adds carries a
composite signature by its own actor that the importing store's `actors`
grants `tik-event`. Events written before the upgrade carry no such
signature, so a bundle holding them no longer imports; import any such
bundle before upgrading.

Connection assertions, which `tik mcp-auth` prints and every replica
sends to its server, are signed with the composite key in `TIK_KEY` and
verified against the composite keys a store's `actors` grants
`tik-event`; an OpenSSH key, or a key an identity binding grants, no
longer authenticates a client of `/mcp` or of the sync API. An agent
writing through `tik prepare` and `tik submit` signs the prepared bytes
with `tik key sign` instead of `ssh-keygen -Y sign`, and a server that
writes with a composite `TIK_KEY` serves its skill manifests unsigned.
A replica still pulls events written before the upgrade, but its server
stores only writes that carry a composite signature.

A key bound through `tik bridge workload` or `tik bridge oidc` cannot
sign writes, so a CI job that records evidence with a per-run OpenSSH key
fails at its first write. A security key no longer satisfies
`{:delegation {:require-touch true}}` for `tik review --batch`, so such a
store trusts no new batch.

## Derivation credits only signed events

Derivation reads only the events that a composite signature by their own
actor covers, or that the store's migration anchor lists as verified for
that actor. Every other event stays in the log and contributes nothing,
and a ticket whose create event is uncredited derives nothing: `tik
status` and `tik explain` name such a ticket and each uncredited event
with its reason, and `tik ls` shows the ticket as one that cannot derive.
A store that has not been migrated therefore derives nothing until it is.
Before upgrading, register every writing actor's composite key, run `tik
migrate composite` (see the administration guide), and add the anchor's
digest as `:anchor` to the store's entry in `~/.config/tik/stores.edn`.

Positive signature verdicts are kept in `.verdict-cache` in the store
root, which belongs in the store's `.gitignore` beside
`.derived-cache.json`.

## 2026.11.30

`tik rederive --serve` binds 127.0.0.1 unless `--host` names another
address. A service that other machines reach, or one running in a
container, stops answering them until it is started with
`--host 0.0.0.0` (or the address it should listen on):

```sh
tik rederive --serve --port 7788 --host 0.0.0.0
```

A multi-store backend (a configuration with `:stores`) refuses an
`:on-failure :run` that names a lowercase placeholder other than `{store}`,
`{pipeline}`, `{exit}` and `{reason}`. Such a placeholder used to reach the
failure report as literal text. Before upgrading, look for any other
lowercase `{name}` in `:run` and remove or correct it; otherwise `tik backend`
names it and does not start. A shell variable such as `${HOME}` in a
`sh -c` script stays as written.

Placeholders in failure reports, notifier commands and alert sink templates
are now filled in one pass. A value that itself holds a placeholder, such as a
ticket title containing `{{stage}}`, appears as written instead of being
filled again.

## 2026.11.29

`tik serve --mcp-token-file F` refuses to start when the token file can be
read, written or executed by its group or by others, and it reads the token
from the file's first line. A token file created under the usual umask of
022 is readable by everybody, so make it owner-only before upgrading:

```sh
chmod 600 ~/.local/state/tik/mcp-token
```

A systemd user unit that passes the file through `LoadCredential=` needs
no change: the copy systemd hands the service is mode 0400.

A server bound to 127.0.0.1 now answers only to `127.0.0.1` and
`localhost` as its Host, so a client that reached it as `[::1]` gets 421;
use `127.0.0.1`. A request whose `Origin` names another site is refused
with 403 on the board as well as on `/mcp`.
