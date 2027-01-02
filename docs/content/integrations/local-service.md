---
title: Local service
description: Run the board, MCP, the bridges, backend and notify from the native binaries, under systemd or by hand.
tags: [serve, bridge, backend, notify, systemd, install]
---

The native binaries `tik` and `tik-server` run everything a long-running
local install needs: `tik bridge <kind>` sweeps, `tik-server serve` for
the board and MCP, `tik-server backend` for scheduled pipelines and
`tik-server notify` for hints. Install both from one release in one
directory, such as `~/.local/bin`: `tik-server` starts the `tik` beside it
for every write and pipeline run and refuses one of another build. They
need no JVM, no babashka and no checkout. Every release checks this with
`dev/native-smoke.sh`, which drives the built binaries through each of
these against loopback stand-ins for GitHub, GitLab, Redmine, Odoo and an
IMAP mailbox.

## The environment

| Variable | Read by | Meaning |
|---|---|---|
| `TIK_ROOT` | every verb | The store. Without it, tik uses the nearest ancestor holding `.tik/`, `tickets/` or `tik.db`. |
| `TIK_ACTOR` | every write | The actor events are signed as. `--actor` overrides it. |
| `TIK_KEY` | every write | The composite key file (`tik key generate`) that signs. `--key` overrides it. A write without one is refused. |
| `GITHUB_TOKEN` | `bridge github` | The token when `github.edn` names neither `:token` nor `:tokens`. |
| `GITHUB_WEBHOOK_SECRET` | `tik-server webhook github` | The HMAC secret when `github.edn` has no `:webhook {:secret …}`. |
| `GITLAB_TOKEN` | `bridge gitlab` | The token when `gitlab.edn` has no `:token`. |
| `REDMINE_API_KEY` | `bridge redmine` | The key when `redmine.edn` has no `:key`. |
| `ODOO_PASSWORD` | `bridge odoo` | The password when `odoo.edn` has no `:password`. |
| `CREDENTIALS_DIRECTORY` | any `{:credential …}` | Set by systemd for `LoadCredential=`. |
| `XDG_RUNTIME_DIR`, `XDG_STATE_HOME` | `notify` | The default socket directory and the cursor. |

Any secret in a bridge config can be a spec instead of a literal:
`{:command "pass show github"}` (the first line of the command's
output), `{:file "/run/secrets/x"}`, `{:env "NAME"}` or `{:credential
"NAME"}`. The credential form is the one to prefer under systemd: the
secret never sits in a file you commit, in the environment or in argv.
An unset variable, a missing file, a failing command and an empty or
blank value are refused rather than read as an empty secret. A command
has one minute to answer, its error output goes to tik's stderr instead
of into the refusal, and a file, credential or output longer than 64 KiB
is refused.

## The board and MCP

```sh
(umask 077; openssl rand -hex 32 > ~/.local/state/tik/mcp-token)
TIK_ROOT=~/work/.tik TIK_ACTOR=claude TIK_KEY=~/.config/tik/claude_ed25519 \
  tik-server serve --host 127.0.0.1 --port 7777 \
    --mcp-token-file ~/.local/state/tik/mcp-token --surfaces http,mcp
```

`/` is the inbox of every role, `/board` the full board, `/tickets.edn`,
`/board.edn` and `/explain/<id>.edn` its data, and `/mcp` the MCP endpoint. `/board.edn` holds every ticket's
derived record: title, process, current and reached stages, facts, what
blocks each next stage, who may act next (`:acts-next`), links and heads. A
ticket whose explanation fails keeps its record, with the reason under
`:blocks-error`. The server keeps each ticket's
derived record in memory and derives a ticket again only when its events,
its pinned definition, the role register, the actors or trust files
change, or time crosses one of its guards' windows. `/tickets.edn` and
`/board.edn` carry an `ETag` and answer `304 Not Modified` to an
`If-None-Match` that names it, and a large answer is gzipped for a client
that sends `Accept-Encoding: gzip`. Clients send the token as `Authorization: Bearer
<token>`. `/mcp` answers both the `initialize` handshake and stateless
2026-07-28 requests; see [MCP server](/integrations/mcp-server/). Calls
on `/mcp` write as `TIK_ACTOR`, which is why the token is required and why
`serve` listens on 127.0.0.1 unless `--host` says otherwise.

## The inbox and passkey sign-in

`/` lists the roles on the left, each with the number of tickets holding
work that role can do now, and on the right those tickets with their stage,
the actions open to the role and a link to their explanation. It reads the
same derivation as `tik next`, so both list the same work. Each view is a
link you can share: `/?role=maintainer`, `/?who=anyone`, `/?who=me`. Add
`inbox.edn` or `inbox.json` in place of `/` for the same view as data, for
example `/inbox.json?role=maintainer`. A ticket that waits on another
ticket appears under "Blocked on another ticket" and counts for no role.

On a server bound to 127.0.0.1, a passkey on a security key signs your
browser in, and `/?who=me` then shows the work your actor can do. Open the
board as `http://localhost:7777`: a passkey belongs to a host name, so it
does not work through `127.0.0.1`. Create the passkey once on `/passkey`,
which asks for the key's PIN and a touch and then prints a command. Run
that command as your actor, with your own key:

```sh
tik passkey bind <registry-ticket> <credential-id> <public-key>
tik passkey ls
tik passkey revoke <registry-ticket> <credential-id>
```

The binding is an attestation on the store's identity-registry ticket,
signed by your key, and only such a signed binding lets the passkey sign in
as you. Every sign-in asks the key for its PIN, so a program on the same
machine cannot sign in without it. A session lasts eight hours or until
the server restarts, and it only selects whose work the board shows; the
board stays read-only. The design and its threat model are
[ADR 0047](/decisions/0047-the-board-is-a-per-role-inbox-and-a-passkey-signs-a-browser-in/).

## The bridges

Each sync bridge reads its config from the store root (`github.edn`,
`gitlab.edn`, `redmine.edn`, `odoo.edn`, `imap.edn`, `pimdir.edn`), or from `--config`,
sweeps once and exits 0, or 1 when any unit of the sweep failed:

```sh
export TIK_ROOT=~/work/.tik TIK_KEY=~/.config/tik/github_ed25519
tik bridge github                       # github.edn: :token or GITHUB_TOKEN
tik bridge gitlab                       # gitlab.edn: :token or GITLAB_TOKEN
tik bridge redmine                      # redmine.edn: :key or REDMINE_API_KEY
tik bridge odoo                         # odoo.edn: :password or ODOO_PASSWORD
tik bridge imap                         # imap.edn: {:imap {:host … :user … :password …}}
tik bridge pimdir                       # pimdir.edn: {:pimdir {:root … :collections […] :since …}}
```

The actor of a sweep is the config's `:actor` (or `github`, `gitlab`,
`redmine`, `odoo`), so `TIK_KEY` must be that actor's key. A server that
cannot be reached, or whose certificate does not chain to a CA the binary
trusts, fails the sweep with a line naming the API, the address and the
cause, and nothing is written. For a server behind a private CA, name a
trust store holding that CA; the binary reads `-D` system properties
before its verb:

```sh
tik -Djavax.net.ssl.trustStore=/etc/pki/internal.p12 \
    -Djavax.net.ssl.trustStorePassword=changeit bridge odoo
```

Every TLS connection of the native `tik` and `tik-server` offers these key
exchange groups, in this order:

```text
SecP384r1MLKEM1024,X25519MLKEM768,x25519,secp384r1,secp256r1,secp521r1
```

The first two are hybrids of ML-KEM, which protect recorded traffic against
a later quantum computer; a server that knows neither takes one of the
classical groups. git and ssh run as programs of their own and bring their
own settings.

The list of a native binary is fixed when it is built, so
`-Djdk.tls.namedGroups` does not change it. `tik` and `tik-server` compare
the whole list that property asks for, its order included, with the one in
effect. When they differ, `tik-server` refuses to start and `tik` prints a
warning and runs. To offer another list, run `tik.jar` on JDK 25.0.5 or
later, where the property takes effect; an older JDK has no ML-KEM group
and is reported the same way.

The detail of each bridge is on its own page:
[GitHub Actions](/integrations/github-actions/),
[GitLab pipelines](/integrations/gitlab-pipelines/),
[Redmine](/integrations/redmine/) and [Odoo](/integrations/odoo/).

## Under systemd

A timer per bridge, with the signing key and the remote's secret handed
over as credentials. The key file is readable only by the unit while it
runs:

```ini
# ~/.config/systemd/user/tik-bridge@.service
[Unit]
Description=Sweep the %i tik bridge
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
EnvironmentFile=%h/.config/tik/bridge-%i.env
LoadCredential=tik-key:%h/.config/tik/%i_ed25519
Environment=TIK_KEY=%d/tik-key
ExecStart=%h/.local/bin/tik bridge ${TIK_BRIDGE}
```

```ini
# ~/.config/systemd/user/tik-bridge@.timer
[Unit]
Description=Sweep the %i tik bridge every 10 minutes

[Timer]
OnBootSec=2min
OnUnitActiveSec=10min

[Install]
WantedBy=timers.target
```

```sh
# ~/.config/tik/bridge-github-work.env
TIK_BRIDGE=github
TIK_ROOT=/home/me/work/.tik
```

`%d` is the unit's credentials directory. A secret the config fetches
with `{:credential "github-token"}` arrives the same way, through another
`LoadCredential=github-token:<file>` line. Enable one instance per bridge
with `systemctl --user enable --now tik-bridge@github-work.timer`.

The board runs as a plain service:

```ini
# ~/.config/systemd/user/tik.service
[Unit]
Description=tik board and MCP on 127.0.0.1:7777

[Service]
Environment=TIK_ROOT=%h/work/.tik TIK_ACTOR=claude
LoadCredential=tik-key:%h/.config/tik/claude_ed25519
LoadCredential=mcp-token:%h/.local/state/tik/mcp-token
Environment=TIK_KEY=%d/tik-key
ExecStart=%h/.local/bin/tik-server serve --host 127.0.0.1 --port 7777 \
  --mcp-token-file %d/mcp-token --surfaces http,mcp
# tik exits with 143 on the SIGTERM of a stop, which is no failure.
SuccessExitStatus=143
Restart=on-failure

[Install]
WantedBy=default.target
```

## Pipelines instead of timers

`tik-server backend` runs the same sweeps from one process on an interval. Each
pipeline runs as the actor its `:as` names, passed as `--actor`, which
takes precedence over a bridge config's `:actor`. `TIK_KEY` is that
actor's key, so one backend process signs as one actor, and the bridge
role of each process has to include it. Put
`pipelines.edn` at the store root:

```clojure
{:pipelines
 [{:id :github  :every "PT10M" :as "tik-backend" :run ["bridge" "github"]}
  {:id :redmine :every "PT10M" :as "tik-backend" :run ["bridge" "redmine"]}
  {:id :board   :watch true                      :run ["serve" "--port" "7777"]}]}
```

```sh
TIK_ROOT=~/work/.tik TIK_KEY=~/.config/tik/backend_ed25519 tik-server backend
```

A probe pipeline for one process passes a selector, so it runs no other
process's probe:

```clojure
{:id :tls-chain :every "PT6H" :as "tik-backend"
 :run ["probe" "--where" "process=tls-chain"]}
```

The backend adds `--at` with the start of the six-hour interval, so several
backends on one schedule write the same events (see
[Recording work](/cli/recording-work/)).

The backend refuses to start when such a selector does not parse or is
blank.

A failing pipeline logs and the others carry on; a `:watch` pipeline is
restarted with backoff when it exits.

## Several stores in one backend

A config with `:stores` serves several stores from one process. Each
store signs with its own key as its own actor, and its board and MCP
answer below `/s/<store>/` with that store's own token:

```clojure
;; ~/.config/tik/backend.edn
{:stores {:work {:root "~/work/.tik" :org "work" :actor "claude"
                 :key {:credential "tik-work-key"}
                 :mcp-token-file "~/.local/state/tik/mcp-token-work"}
          :home {:root "~/home/.tik" :org "home" :actor "claude"
                 :key {:command ["pass" "show" "tik/home"]}}}
 :serve {:host "127.0.0.1" :port 7777}
 :notify {}
 :pipelines [{:id :github-work :store :work :every "PT10M" :run ["bridge" "github"]}]}
```

```sh
tik-server backend --config ~/.config/tik/backend.edn
```

`:stores` may instead be a vector of names, `:stores [:work :home]`: the
backend then serves those entries of the host's store registry,
`~/.config/tik/stores.edn`, which hold the same keys, so each store is
described once per host. Only the named entries are served, and a name
the registry does not hold, or an entry with `:url`, refuses the backend.

- `:key` is a path, `{:file …}`, `{:credential …}` or `{:command …}`.
  A command's whole output is written to an owner-only file below
  `XDG_RUNTIME_DIR` for as long as the backend runs. `{:env …}` is
  refused.
- At start, each key must be a composite key that the store's own
  `actors` file grants to the store's `:actor` with `tik-event`; the
  backend proves it holds the key by signing a challenge under
  `tik-actor-proof`, which no event signature can stand in for. Two stores with different `:org` may not
  resolve to the same key unless `:allow-shared-keys [[:work :home]]`
  says so.
- An MCP token file must hold at least 32 characters and be readable by
  you only, and each store needs its own. A token sent to another store's
  path is refused with 401.
- A pipeline names its `:store`. It runs as that store's actor, or as
  `:as`, which that store's `actors` file must grant the key to. It may
  not pass `--key`, `--actor` or `--config`, and may not run `serve`,
  `notify`, `mcp` or `backend`, which the backend provides for every
  store itself.
- `:notify` takes the settings of a `notify.edn` and watches every store
  of the backend.
- `:serve :limits {:address/requests {:per-minute 600 :burst 120}}`
  bounds the requests of each source address, whichever store it asks,
  and `:serve :trusted-proxies ["127.0.0.1"]` names the reverse proxies
  whose `X-Forwarded-For` names that source. A store's own `:limits`
  bound its actors and blobs: `:actor/requests` and `:actor/bytes` (each
  `{:per-minute n :burst m}`), `:submit/events`, `:store/blob-bytes` and
  `:probe/waiting`.
  A limit left out keeps its default; the defaults and the answers are in
  [Remote stores](../cli/administration.md#remote-stores).
- `TIK_ROOT`, `TIK_STORE`, `TIK_KEY`, `TIK_PQ_KEY` and `TIK_ACTOR` must
  not be set in the backend's environment, and neither may `GITHUB_TOKEN`,
  `GITHUB_WEBHOOK_SECRET`, `GITLAB_TOKEN`, `REDMINE_API_KEY` or
  `ODOO_PASSWORD`: every pipeline inherits the environment, so a token
  meant for one store's bridge would reach all of them. Name the secret
  in the bridge's config instead.

Any problem with any store refuses the whole backend and lists every
problem, so a running backend always serves every store it names.

### The git export

A store can leave its git history to the backend: `:export` writes the
ticket files the store gains into a git checkout, commits them and
pushes them to the checkout's remote, so nobody who writes through the
backend commits or pushes the store. The store may have any backend. A
SQLite store, which keeps git off every write, exports into the
checkout `:checkout` names:

```clojure
{:stores {:metio {:root "~/.local/share/tik/metio" :org "metio" :actor "tik-server"
                  :key {:credential "tik-metio-key"}}}
 :serve {:host "127.0.0.1" :port 7777}
 :export {:metio {:checkout "~/git/github.com/metio/.tik"
                  :every "PT1M" :remote "origin" :branch "main"
                  :key {:file "~/.config/tik/deploy-key-metio"}
                  :lock "claude-loops.lock"}}}
```

| Key | Meaning | Default |
|---|---|---|
| `:checkout` | The git checkout the store is exported into: the top of its checkout, and never the store's own root. Without it the store's root is the checkout, which only a file store can be. | the store's root |
| `:every` | How often the export runs, as an ISO-8601 duration. Each run also takes in what the remote gained, so an event pushed there reaches the store within this interval. It also runs at start, and two seconds after a write through the store's MCP endpoint. | `PT1M` |
| `:remote`, `:branch` | Where it pushes. The checkout must be on that branch; on any other the run is deferred. | `origin`, `main` |
| `:push` | `false` commits without pushing and never contacts the remote. | `true` |
| `:key` | The SSH deploy key git reaches the remote with, alone and in batch mode: a path, `{:file …}`, `{:credential …}` or `{:command …}`. Without it git uses its own configuration. | |
| `:author` | `{:name … :email …}` of the commits. | the store's `:actor`, at `tik.invalid` |
| `:lock`, `:lock-timeout` | The lock file in the checkout's git directory the run holds, and how many seconds it waits for it. Name the lock the checkout's other committers take. | `tik-bridge.lock`, `120` |

With a `:checkout`, each run first imports every ticket file the
checkout's branch holds and the store lacks through the admission gate
(`tik import --verify`). A `git pull` or `git reset` in the checkout
writes the remote's files there without the gate, and the store would
otherwise never hold them; the remote's later events on the same
tickets would then be refused and stop every push. What the gate
refuses stays out of the store and is logged as `EXPORT refused`, and
the run goes on to commit and push the store's own files. The run then
writes into the checkout every file of the store it lacks, in the file store's layout: event files, their
signature and witness sidecars, blobs under `tickets/<id>/blobs/` and
archived definitions under `processes/by-hash/`. Events are written as
`tik export` writes them, so `tik verify` passes on the checkout and its
ticket files equal those of `tik export` by `sha256sum`. A file the
checkout already holds is never replaced. The store's trust files
(`actors` and the others) are not exported; the checkout keeps its own,
which `tik verify` there reads.

Each run then commits the new event files, sidecars, blobs and archived
definitions under `tickets/` and `processes/by-hash/` in one commit,
whose message names every ticket with its event count, and makes no
commit when there is nothing new. With a `:checkout`, only files the
store holds with the same bytes are committed, so a ticket somebody
wrote into the checkout directly stays out of the commit. Every other
change in the checkout is left alone and logged.

The push is a plain `git push`, never forced. Before it, everything the
branch adds to what the remote last held must add such files, so a commit
that changes anything else, by whoever, is never pushed. What the remote
last held is the backend's own record under `refs/tik-export/`, which only
its pushes and intakes move; a `git fetch` in the checkout changes nothing
the export decides by. A remote that lacks the branch, such as a freshly
created empty repository, gets it from the first push, as long as every
file of the branch is such a file; otherwise push the branch once yourself
and the export continues from there.

A run learns that the remote moved when the remote refuses its push, or,
with nothing to push, from one `git fetch`. It then checks what the
remote's new commits hold:

- They must descend from what the backend pushed last. A rewritten remote
  is refused, and stays refused until a person decides which history is the
  store's.
- Below `tickets/` and `processes/by-hash/` they may only add files. A
  remote that changes or removes an event file is refused.
- Every other change, such as a commit to `actors`, `role-register`, a named
  definition or a runbook, joins the branch as the remote has it and is
  never written into the served store. Trust inputs change through the
  server, never through git; the branch keeps the maintainer's commit, and
  the export goes on.
- A file of an event the store holds in its quarantine joins the branch the
  same way and stays out of the store.
- The files the store lacks are imported through the admission gate
  (`tik import --verify`) into the served store, with a `:checkout`
  also those the checkout already holds. Unless every one is
  admitted, nothing is merged or pushed.
- Each of those files must be a regular file. A symlink is refused before
  the import, since its target would be a file of the backend's host.

Then the branch moves to the remote's tip when it has no commit of its
own; otherwise a merge commit joins the two. Neither switches the
checkout. A refused push is then tried again. Backends that share a
remote therefore come to rest once each has the others' events. Before each run commits, a file
the export committed itself and has not pushed yet, and that the served
store no longer holds because its maintainer quarantined or removed it,
leaves those commits: the branch moves back to what the remote last held,
the file leaves the index, and the rest is committed anew. Commits the
remote received are never rewritten, and a file the export committed
itself is never imported back into the store. A push or fetch that fails for any other
reason, such as an unreachable remote, leaves the store's files and the
commits as they are, and the next run tries again. A refused or failed run is
logged as `EXPORT refused` or `EXPORT failed` under `[<store>/export]`.

### Moving a served file store to SQLite

A file store that is a git checkout today becomes a SQLite store with
the checkout as its export target in four steps. Stop the backend and
every writer of the checkout first, so no event lands in it meanwhile.

1. Copy the store out of the checkout into the new root, without its
   git directory, and convert the copy:

   ```sh
   mkdir -p ~/.local/share/tik/metio
   rsync -a --exclude .git ~/git/github.com/metio/.tik/ ~/.local/share/tik/metio/
   cd ~/.local/share/tik/metio && tik store migrate --to sqlite && tik verify
   ```

   `tik store migrate` moves every event and sidecar into `tik.db` and
   the blobs to `blobs/<id>/`, checks the counts and only then removes
   `tickets/`. The trust files and `processes/` stay where they are.
2. Point the store's `:root` at the new directory and add `:checkout`
   naming the old one to its `:export` block.
3. Start the backend. Its first export finds nothing new: the checkout
   already holds every file of the store.
4. Point agents and scripts at the backend's replica URL; nothing
   writes the checkout any more except the export.

The checkout stays the backup. `tik verify` there and a comparison
with `tik export` of a replica show that it holds every event the store
does.

## Bridges and mailboxes as pipelines

A multi-store backend replaces one systemd timer per bridge. Each run of
a pipeline is a child process of the `tik` of the same build that sees only its own
store's root, key and actor, so a bridge signs as its own delegate in its
own store, and nothing one run keeps in memory reaches another store's.

```clojure
{:stores {...}
 :on-failure {:run ["notify-send" "--urgency=critical" "tik {store}/{pipeline}" "{reason}"]
              :repeat "PT1H"}
 :pipelines
 [{:id :github-work :store :work :every "PT10M" :as "github"
   :key {:credential "github-work-key"} :config "github.edn" :run ["bridge" "github"]}
  {:id :redmine-work :store :work :every "PT10M" :jitter "PT2M" :timeout "PT5M" :as "redmine"
   :key {:credential "redmine-work-key"} :run ["bridge" "redmine"]}
  {:id :support-mail :store :work :watch true :as "mail"
   :key {:credential "mail-work-key"} :config "imap.edn" :run ["bridge" "imap" "--watch"]}]}
```

| Key | Meaning | Default |
|---|---|---|
| `:every` | The interval of a scheduled pipeline, as an ISO-8601 duration. Fires sit on a grid from the backend's start, so they do not drift by the run time. | |
| `:jitter` | Each fire lands at a random point within this window after its grid point. | `PT1M`, at most half of `:every` |
| `:timeout` | A run still going after this is stopped (SIGTERM, then SIGKILL five seconds later) and counts as failed. | `:every`, and `PT12M` with `:on-change` |
| `:watch` | A continuous pipeline, restarted after 1 s, doubling to 60 s while it keeps failing fast, and back to 1 s once a run lasted a minute. | |
| `:on-change` | `true` for a pipeline that probes a ticket after an event on it or on request, in place of `:every` and `:watch`. | |
| `:quiet` | How long a changed ticket must be quiet before an `:on-change` pipeline probes it, from `PT1S` to `PT1M`. | `PT10S` |
| `:config` | The verb's config file, relative to the store's root, absolute, or `~/…`; it must exist when the backend starts. | the verb's default file at the store's root |
| `:as`, `:key` | The delegate the run signs as, and its key, which the store's `actors` file must grant to it. | the store's actor and key |

The backend's own keys:

- **No overlap.** A pipeline due while its previous run still goes is not
  started again; the skip is logged and the next fire is its next grid
  point. Different pipelines run at the same time.
- **Catch-up.** Fires missed while the backend was stopped or the machine
  slept collapse into one run, which lands within the jitter window of the
  moment the backend noticed, at most 30 seconds after a resume.
- **`:on-failure`** runs a command, without a shell, when a run fails or
  times out, with `{store}`, `{pipeline}`, `{exit}` and `{reason}` filled
  in. Any other lowercase `{name}` in `:run` refuses the configuration, so a
  misspelled placeholder is reported when the backend starts, while a
  shell variable such as `${HOME}` stays as written. A
  pipeline is reported when it starts failing and again every
  `:repeat` while it keeps failing; `"PT0S"` reports every failure, as a
  unit's `OnFailure=` does.
- **The journal.** Every line is labelled `[store/pipeline]`, and under
  systemd it carries a priority, so `journalctl --user -u tik-backend -p
  warning` shows the pipelines' error output and the failure reports.
- **`:exec`** names the command that runs this build's `tik`. The native
  `tik-server` finds the `tik` beside it or on `PATH`, and babashka and
  the JVM find themselves; set it when none applies. `tik-server` hands its
  trust store and `jdk.tls.namedGroups` on as `-D` options: behind the
  program when that is `java`, as in `["java" "-jar" "tik.jar"]`, and as the
  first arguments of any other program. A wrapper script has to pass them
  to the `tik` it starts.

Two pipelines of stores with different `:org` may not sign with the same
key unless `:allow-shared-keys` names the pair of stores: one
organisation's delegate never signs for another's.

## Probes on change and on request

A pipeline with `:on-change true` probes a ticket soon after the ticket
gained an event, so a stage that waits for a probed fact does not wait for
the next timed run:

```clojure
{:id :feature-changes :store :work :on-change true :as "github"
 :key {:credential "github-work-key"}
 :run ["probe" "--where" "process=feature" "--reclaim" "bridge"]}
```

Its `:run` is `probe --where SELECTOR`, optionally with `--reclaim ROLE`, and
nothing else. The selector decides which tickets, and so which probe scripts,
the server runs. When several such pipelines of a store pick one ticket, the
first in the file probes it. `:period`, `:jitter` and `:config` are refused.

- **When.** The backend looks for changes every two seconds. A ticket is
  probed once it was quiet for `:quiet`, and at the latest a minute after its
  first change. The facts of the probe itself do not count as a change; an
  event stored while the probe runs does. Settled tickets are left alone.
- **One at a time.** Each store probes one ticket at a time, requested tickets
  first, and waits ten seconds between two probes of the same ticket.
- **Failures.** A failed probe is tried again after a minute, then after
  longer delays of up to ten minutes. `:on-failure` runs when one ticket
  failed three times in a row, and at once when the host lacks what a probe
  needs, such as the checkout. A blocked ticket waits for its next event, a
  request or a timed sweep.
- **Starts.** The first start probes nothing. Later starts probe the tickets
  that changed while the backend was down.
- **Cost.** Looking for changes is one indexed query on a SQLite store. A file
  store lists the event directory of every ticket each time, so use SQLite
  for a large one.

A change that exists only at the forge, such as a finished check, is no event
on the ticket. Keep a timed pipeline for those, or ask for a probe:
[`tik probe <id> --server`](/cli/recording-work/#ask-the-server-for-a-probe).
An actor may wait for the probes of 20 tickets at once; `:probe/waiting` in the
store's `:limits` changes that.

What the last probe of a ticket read is kept under
`$XDG_STATE_HOME/tik/probed/`, per ticket, actor and role. Pipelines that probe
the same tickets should name the same `:as` and the same `--reclaim`, or each
repeats what the other probed. Losing the directory costs probes, not facts.

### Mailboxes

`bridge imap` reads one mailbox under `:imap`, or several under
`:mailboxes`. Every other top-level key is a default for each mailbox, so
adding a support address is one more list entry:

```clojure
;; imap.edn at the store's root
{:dkim {:require true :authserv-id "mx.example.org"}
 :default-actor "mail"
 :mailboxes
 [{:id "support-example-org" :process :support
   :imap {:host "imap.example.org" :user "support@example.org"
          :password {:command ["pass" "show" "mail/support@example.org"]}}}
  {:id "support-app" :process :app-support
   :imap {:host "imap.example.org" :user "support@app.example"
          :password {:credential "support-app-imap"}}}]}
```

Each mailbox has its own connection, its own backoff and its own
`:process`, and its lines are labelled with its `:id`. `bridge imap
--mailbox <id>` reads only that one. A `:mailboxes` list, and every
mailbox a backend watches, must:

- require DKIM at a pinned verifier, `:dkim {:require true :authserv-id
  …}`, the id your receiving MX stamps on `Authentication-Results`, so a
  forged From is never credited to anybody (see below);
- take its password from `{:command …}`, `{:credential …}` or `{:file
  …}`, never a literal and never `{:env …}`;
- under a backend, be signed by a key the store grants to every actor a
  mailbox records mail as: `:default-actor` and each `:from->actor` value.

#### The time of a mail's events

Every event of an ingested mail carries the time the mail states, so that
two bridges that read one mailbox write the same events. That time is the sender's `Date:`, read leniently: comments,
folded spaces, a wrong weekday and the obsolete years and zones of RFC
5322 are understood. It is used within bounds, because the sender chooses
the header and a guard such as `[:elapsed-since :ticket/create "PT48H"]`
measures from it:

- Without a usable `Date:`, which includes a mail that carries two, the
  oldest `Received:` takes its place.
- A `Date:` more than five minutes after the oldest `Received:` is
  replaced by that `Received:`, with a warning.
- A mail with neither header is refused and nothing is written.
- A mail whose time is more than five minutes ahead of the bridge's clock
  is deferred and nothing is written. `bridge pop3` and `bridge imap`
  without `--watch` read it again on their next run. `bridge email` exits
  75, so the mail server tries again later. `bridge imap --watch` reads it
  again when it restarts, and `bridge pimdir` on its next full sweep.
- A mail that opens a ticket has a time older than `:max-date-age`
  replaced by the bridge's clock minus that age, rounded down to the
  hour, with a warning. The ticket's age then counts from up to
  `:max-date-age` plus one hour before tik read the mail. Two bridges
  write the same events for such a mail only when they read it within one
  clock hour.
- A reply keeps its time, however old, since replies take effect in the
  order they were written.

`:max-date-age` is an ISO-8601 duration string, `"PT1H"` by default, set
on a mailbox or at the top level as a default for all of them;
`bridge.edn`, `pop3.edn` and `pimdir.edn` take it at the top level. Keep
it longer than the poll interval plus the usual delivery delay, and low
enough that one hour more is still below the shortest `:elapsed-since`
window of the receiving process.

#### Folders

A mailbox reads INBOX unless its `:imap` names another folder as
`:mailbox`, or several as `:folders`. Each `:folders` entry is a folder
name or a prefix pattern ending in `*`:

```clojure
:imap {:host "imap.migadu.com" :user "suppliers@example.org"
       :password {:command ["pass" "show" "mail/suppliers"]}
       :folders ["INBOX" "suppliers/*"]}
```

Migadu files `suppliers+apple@example.org` into a folder it creates for
the tag, so a pattern such as `"suppliers/*"`, or `"*"` for every folder,
reads each new tag folder without a config change. Write names as they
read, `"Größe"` rather than its modified UTF-7 form; tik encodes and
quotes them for the server.

- A folder named explicitly must exist: if the server refuses to select
  it, the poll of that mailbox fails, and a watch says why and reconnects.
- A pattern is matched again on every poll and every wake of a watch, so
  a folder created in between is read from then on. A pattern that
  matches nothing is reported on stdout and is no error.
- A pattern matches only selectable folders of the account's own
  namespace. Folders the server lists under other users' or shared
  namespaces (`Other Users/…`, `Shared/…` on Dovecot) are never read.
- `*` may appear only as the last character, an entry may not repeat,
  and `:folders` replaces `:mailbox`. POP3 has no folders, so
  `bridge pop3` refuses both keys.
- With `:folders`, output names a message `"<folder>":<uid>`, since a UID
  is unique only within its folder.

`--watch` holds one connection per mailbox and IDLEs on its first folder,
so mail there is ingested the moment it arrives. On every wake, and at
least every `:poll-ms`, it lists the folders again and reads every folder
from where it last stopped, read or unread. `:poll-ms` defaults to 25
minutes for one folder and to 5 minutes for several folders or a pattern,
which bounds how late mail in the other folders, and a new folder, is
seen. To have a second folder pushed too, give it its own `:mailboxes`
entry with the same account; each entry has its own connection. ADR
0053 records why one connection is the default.

#### The DKIM verdict

tik reads only the topmost `Authentication-Results` header of a message,
the first one in its header block. The MTA that delivered the message
prepended that header above every header the sender wrote, so a sender
cannot place a header above it. When the topmost header names a verifier
other than `:authserv-id`, the message is refused, even if a header
further down claims the trusted id and `dkim=pass`. The From domain must
then be the `header.d` of a `dkim=pass` in that header, or a subdomain
of it.

This holds only when your receiving MTA stamps every message it
delivers. A message it delivers without a header of its own keeps the
sender's headers on top, and a forged header there is read as the
verdict. Check how your provider treats mail between two of its own
customers before you rely on the gate.

`:authserv-id` takes one of:

- a string, compared with the whole id, ignoring case:
  `"mx.example.org"`;
- a pattern, `{:pattern "mx[0-9]+\\.example\\.org"}`, matched against
  the whole id, ignoring case;
- a list of both: `["mx.example.org" {:pattern "…"}]`.

A pattern always matches the whole id, so `mx[0-9]+\.example\.org`
never accepts `evil.mx1.example.org` or `mx1.example.org.attacker.test`.
It may use letters, digits and `-`, `\.` for a dot, `\d`, character
classes such as `[0-9]`, groups with alternatives such as `(mx|smtp)`,
and the quantifiers `?`, `*`, `+` and `{n,m}`. It must end in a literal
domain of at least two labels, such as `\.example\.org`. An unescaped
`.`, `^`, `$`, a top-level `|`, inline flags and any other construct are
refused when the config loads, and so is a pattern that matches an empty
id.

Some providers stamp the name of the receiving MX host rather than one
id for the domain. Migadu stamps `mx13.migadu.com` or a sibling host,
whichever received the message, so pin it with a pattern:

```clojure
{:dkim {:require true :authserv-id {:pattern "mx[0-9]+\\.migadu\\.com"}}}
```

Migadu was seen adding no `Authentication-Results` header to mail sent
from one Migadu mailbox to another, so such mail is refused. If Migadu
also keeps an `Authentication-Results` header that a Migadu-hosted
sender wrote into such a mail, that forged header is the topmost one;
whether it does has not been checked.

Every IMAP and POP3 connection checks that the server's certificate is
trusted and names the host, and plaintext (`:tls false`) is refused for
any host that is not written as a loopback address (`localhost`,
`127.x.x.x`, `::1`).

### A local pimdir store

`bridge pimdir` reads the mail a local [pimdir](https://github.com/pimalaya/pimdir)
store holds, such as the one neverest syncs, and ingests it through the
same routing, DKIM gate, sender block and loop guards as `bridge imap`.
It reads the store as pimdir's reader profile (storage-v1.0.0) allows:
`pimdir.db` read-only, no lock on `owner.lock` or `objects.lock`, and
nothing of its own written under the store, so it runs beside neverest
at any time.

```clojure
;; pimdir.edn at the store's root
{:pimdir {:root "/home/me/.local/share/pimdir"
          :account "example"
          :collections ["example/INBOX"]
          :since "2026-12-01T00:00:00Z"}
 :process :support
 :default-actor "mail"
 :dkim {:require true :authserv-id "mx.example.org"}}
```

- `:collections` are collection ids as the store records them (neverest
  prefixes each with its account, `example/INBOX`), all of the mail kind
  and of `:account`; leave `:account` out for a store without accounts.
  A collection that is missing, renamed or of another kind stops the
  sweep with its name.
- An entry ending in `*`, such as `"suppliers/*"`, names every mail
  collection of `:account` whose id starts with what comes before the
  `*`. It is matched again on every sweep, so a folder the mail server
  creates later, as Migadu does for each `suppliers+<company>@` tag, is
  read from `:since` on the next sweep while the other folders keep
  their place. Collections of another account or of another kind never
  match. A pattern that matches nothing yet is reported and the sweep
  goes on.
- `:since` is required: mail dated before it is never read, so the
  first sweep does not turn years of mail into tickets. Undated mail is
  read. `:since` can reach mail older than `:max-date-age`, whose
  tickets then start at up to an hour more than that age rather than at
  the mail's date.
- `:max-bytes` (25 MiB by default) bounds a message; a larger one is
  skipped and reported. `:poll-ms` (2000) sets how often `--watch` asks
  the store whether it changed.

Each sweep follows the store's change feed from a cursor kept in
`$XDG_STATE_HOME/tik/bridge-pimdir` (or the `:state-dir` the `:pimdir`
block names), and reads only the mail that arrived or changed since. A
missing cursor, another store or a restored one, or a changed config
reads the collections in full again. That costs time and nothing else:
mail already on record is recognised and nothing is written for it, so no
ticket moves and no reply goes out.

Every message body is checked against the BLAKE3 name it is stored
under before it is read. A body that fails, is missing, is a link or is
too large is skipped with a line naming it, and the sweep goes on. A
store whose directory or `pimdir.db` other users can read or write is
refused, and so is a store written by a pimdir draft or by a later
storage version this tik cannot read.

`--watch` keeps sweeping whenever neverest commits; under a backend it
is a `:watch true` pipeline with `:run ["bridge" "pimdir" "--watch"]`,
held to the same rules as a mailbox list. The bridge needs the tik
binary or the JVM; under babashka it says so.

### Under systemd

One unit replaces the board's service and every bridge timer. The keys
of the delegates arrive as credentials; the store keys come from a
password manager here, and `{:credential …}` works for them as well:

```ini
# ~/.config/systemd/user/tik-backend.service
[Unit]
Description=tik: the boards, MCP, bridges, mailboxes and notifier of every local store
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%h/.local/bin/tik-server backend --config %h/.config/tik/backend.edn
LoadCredential=github-work-key:%h/.config/tik/github-work_ed25519
LoadCredential=redmine-work-key:%h/.config/tik/redmine-work_ed25519
LoadCredential=mail-work-key:%h/.config/tik/mail-work_ed25519
LoadCredential=support-app-imap:%h/.config/tik/support-app-imap
# the MCP tokens live here; the backend refuses a token others can read
StateDirectory=tik-backend
StateDirectoryMode=0700
# tik exits with 143 on the SIGTERM of a stop, which is no failure.
SuccessExitStatus=143
Restart=on-failure
RestartSec=10
# a stop also ends every run the backend started
KillMode=control-group

[Install]
WantedBy=default.target
```

The backend refuses `TIK_ROOT` and the bridges' token variables, so the
unit sets none of them. Disable the bridge timers and the old board
service when it starts, and point MCP clients at `/s/<store>/mcp`.

### Reporter pseudonyms and block lists

A mailbox can record who sent each report without writing the address
into the store, and refuse senders who only send garbage. Both keys go
on a mailbox or at the top level as a default for all of them:

```clojure
{:reporter {:key {:credential "reporter-key"}
            :table "~/.local/state/tik/reporters"
            :fact [:reporter :id]}
 :block {:addresses ["noise@example.net"]
         :domains ["spam.example"]
         :pseudonyms ["hmac-sha256:<64 hex digits>"]}}
```

With `:reporter`, a new ticket from a sender the DKIM gate authenticated
carries the fact `[:reporter :id]` (or the `:fact` you name) holding
`hmac-sha256:` and the hex HMAC-SHA256 of the lower-cased address under
your key. Without the key nobody can reverse it; with it, a guessed
address can be checked, so guard the key like a signing key. It comes
from `{:command …}`, `{:credential …}` or `{:file …}`, holds at least 32
bytes (`openssl rand -hex 32` prints 64), and is resolved once when the
bridge starts. The bridge refuses to start when `:reporter` lacks a key,
lacks `:dkim {:require true …}`, puts its table inside the store, or
names a process that does not declare the fact with a schema a
pseudonym satisfies:

```clojure
:process/facts {[:reporter :id] [:re "^hmac-sha256:[0-9a-f]{64}$"]}
```

A comment on an existing ticket records no pseudonym, and a `tik>` line
in a mail can never set the reporter fact.

The table maps each pseudonym to its address and the time it was first
seen. It is a directory only you can enter (0700), one file per
pseudonym (0600), and it stays on this machine, outside the store, so it
is never committed or pushed:

- `tik reporter show <pseudonym>` resolves one;
- `tik reporter forget <address|pseudonym>` deletes its rows for an
  erasure request, after which the pseudonym on the tickets resolves to
  nothing (backups of the table keep what they hold until they expire);
- `tik reporter stats [--format json]` counts tickets per pseudonym,
  showing the address where a row exists and `(forgotten)` where none
  does.

Each takes `--table <dir>`, or reads the table from `--config <imap.edn>`
(by default `imap.edn`, else `bridge.edn`, at the store's root) with
`--mailbox <id>` when the config names several.

`:block` refuses a sender after the DKIM gate and before anything is
written; the poll logs the rule that matched, never the address or the
body, and goes on with the next message. A domain matches itself and
every subdomain on a label boundary, so `spam.example` also blocks
`mail.spam.example` and not `nospam.example`. Listing `:pseudonyms`
keeps plaintext out of the config and needs `:reporter`, whose key
computes a sender's pseudonym; a block by pseudonym still holds after
the sender's row was forgotten.

## Hints

```sh
tik-server notify --config ~/.config/tik/notify.edn          # the notifier
tik-server notify watch --store work --where "stage=:asked"  # one JSON line per hint
tik-server notify watch --store work --facts merge.queue     # ... and per change of merge.queue
tik-server notify watch --store work --ttl PT10M             # ... for ten minutes at most
```

A watch ends when its subscription does: at `--ttl`, or after an hour
without it. The notifier ends the subscription; if it has not done so
10 seconds after the time to live, the watch closes the connection
itself and says so on stderr, so a script that waits on a watch is
never held longer than the time it asked for.

See [Claude Code](/integrations/claude-code/) for the notifier's config
and what a hint holds.

## Reviews on the desktop

`tik notify desktop` shows one desktop notification of everything that
waits for your review, the same set `tik review --list` prints, and
keeps it current. It talks to any freedesktop notification server
(dunst, GNOME, KDE) through `notify-send` and `gdbus`, so both have to
be installed. It reads the store directly and needs no tik server.

- A changed set replaces the notification instead of stacking a new
  one; an unchanged set shows nothing new; an empty set closes it.
- A ticket whose log does not verify is left out of the set.
- The notification never expires on its own, and carries the category
  `tik.review.waiting` and the dunst stack tag `tik-review` for rules.

```clojure
;; ~/.config/tik/desktop.edn
{:store "~/work/.tik"
 :actor "alice"
 :given ["review.verdict=approved"]   ; the k=v you would pass to tik review
 :on-click :confirm                   ; or :sign
 :confirm ["foot" "--hold" "--" "tik" "review" "--pick" "review.verdict=approved" "{items}"]
 :sign ["tik" "review" "review.verdict=approved" "--yes" "{items}"]
 :poll "PT30S"                        ; how often the store is checked for changes
 :refresh "PT15M"}                    ; a full re-read for guards that depend on time
```

With `--pick` the click opens the announced items in `tik review`'s
[picking mode](/cli/recording-work/#choosing-what-to-sign), which shows
each one and signs those you mark. Its header says how many of them
changed or no longer wait.

A click acts on exactly the items its notification announced. Each item
goes to the program as a pin, `<process>@<hash>` for a definition or
`<ticket-id>@<heads>+plan-<digest>` for a ticket, in place of the element
`{items}`, and `tik review` matches a pin only while the item is
unchanged and the same facts would be signed. The program therefore has
to pass the same `k=v` as `:given`: with other values the pins match
nothing and the click signs nothing.
Anything that arrived or changed after the notification was shown is
not signed by that click. Only the `notify-send` that showed a
notification receives its click, and the pins come from the notifier's
own memory, never from the notification's text. A program without
`{items}` is refused.

- With `:on-click :confirm`, the default, the click starts the
  `:confirm` program: a terminal running the review, which lists every
  item with the values it would sign and waits for your answer.
- With `:on-click :sign`, the click runs the `:sign` program at once
  and replaces the notification with what it signed or why it failed;
  the notifier also logs it. Choose it only where no other program can
  reach your session bus: any program on the bus can invoke a
  notification's action (`dunstctl action`, for example) the same way a
  click does.

The notifier holds no signing key; the program a click runs signs as
whoever runs the notifier. dunst closes a notification on a left click
unless `mouse_left_click` includes `do_action`.
