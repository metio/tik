---
title: Agent sessions
description: Watch the agent sessions of a role, end the stalled ones and see what each of them is doing.
tags: [dispatch, agents, sessions, launchd, systemd]
---

An agent session can stop working without ending. It stays listed as busy,
holds its place among the sessions an account may run, and its ticket only
shows that nothing happens. `tik dispatch` watches the sessions of one role
in the account that runs them, names the stalled ones and, when told to,
ends them.

```sh
tik dispatch check  --role worker --config dispatch.edn   # try each command once, print the verdicts
tik dispatch run    --role worker --config dispatch.edn   # watch until stopped
tik dispatch status --role worker                         # what it last saw
tik dispatch retry <ticket> --role worker                 # forget a ticket's stalled ends
```

These four start and wake no session and sign no event. What a role should
start next is a question to the store, see
[Dispatch policy](/integrations/dispatch-policy/). `status` and `retry`
need no server and no running dispatcher. They find its state by the store
and the role; when the configuration names a `:state-dir`, pass them
`--config` too.

## Configuration

```clojure
;; ~/.config/tik/dispatch-worker.edn
{:mode :report                          ; or :end
 :list  ["agent-sessions" "list" "--json"]
 :end   ["agent-sessions" "end" "{ticket}"]
 :queue ["build-queue" "--status" "--json"]}
```

| Key | Default | Meaning |
|---|---|---|
| `:list` | required | The command that lists the sessions. |
| `:end` | required | The command that ends the session of `{ticket}`. |
| `:queue` | none | The command that names the processes waiting in a queue. Without it, a session with a running tool call is never ended. |
| `:mode` | `:report` | `:end` ends stalled sessions; `:report` only names them. |
| `:interval` | `"PT1M"` | The time between two looks. |
| `:quiet` | `"PT1H"` | How long a session is silent before it can be stalled. |
| `:hang` | `"PT3H"` | How long a tool call is measured before it can count as hanging. |
| `:busy-cpu` | `60` | The CPU seconds an hour that show a tool call at work. |
| `:together` | `"PT10M"` | Sessions that fell silent within this time of each other form a group. |
| `:give-up-after` | `2` | Stalled ends without progress after which a ticket is given up. |
| `:read-timeout` | `"PT30S"` | The deadline of each command that reads. |
| `:end-timeout` | `"PT5M"` | The deadline of `:end`. |
| `:observed` | see below | The fact paths bridges and probes record. |
| `:state-dir` | `$XDG_STATE_HOME/tik/dispatch/<store>-<role>` | Where the lock and the state file live. |

An unknown key or a bad value refuses the start and names the key. `run`
also tries the list, the queue and `ps` once and refuses to start when one
of them fails.

A path in `:observed` covers the facts below it. Unless set, it is:

```clojure
[[:pr] [:merge] [:gate] [:session] [:ci :standing]
 [:plan :standing] [:result :standing] [:repo :class]]
```

### What the commands print

The list is a JSON array with one object per session:

| Key | Value |
|---|---|
| `ticket` | the full ticket id |
| `id` | the session's own id |
| `state` | `working`, `blocked`, `done`, `stopped` or `failed` |
| `status` | `busy` or `idle`, for a working session |
| `pid` | the process of the session |
| `startedAt`, `lastOutputAt` | epoch milliseconds |
| `toolPids` | the processes of its running tool calls, possibly empty |
| `waitingFor` | what a blocked session waits for |

Only a busy session needs `pid`, `startedAt`, `lastOutputAt` and
`toolPids`. Other keys are ignored. A session that lacks a key it is judged
by is `not-judged` and never ended. `lastOutputAt` has to include the output
of subagents, or a session that waits for one looks silent.

The queue is a JSON object whose `waiters` is an array of objects with a
`pid`.

## Verdicts

The first line that applies decides, and only `stalled` sessions are ended.

| Verdict | When |
|---|---|
| `not-judged` | something the judgement needs is missing or could not be read |
| `permission`, `question` | the session is blocked on a permission or an answer |
| `ended-turn` | it is done, stopped, failed or idle |
| `active` | it wrote output within `:quiet` |
| `tool-waits` | a tool call waits in the queue |
| `tool-works` | a tool call uses CPU, or was not yet watched for `:hang` |
| `tool-unknown` | a tool call runs and there is no `:queue` |
| `own-event` | the account's actor signed an event on the ticket within `:quiet` |
| `held-group` | it is stalled, together with others |
| `stalled` | nothing above applies |

The CPU readings of a tool call live in memory, so a restarted dispatcher
watches it for a full `:hang` again. A tool call that only waits for
something remote for longer than that counts as hanging; raise `:hang` where
such calls are normal.

Sessions that fell silent together are held back, because a usage limit or
an outage looks like this. They are ended one by one once each was silent
for `:hang`, and these ends do not count towards giving up.

## Ending and giving up

A session is ended after two looks in a row called it stalled, at most one
per look. The dispatcher reads everything again first, and any change
cancels the end. After the end command it stops the processes of the
session's tool calls that still run, with TERM and ten seconds later KILL.

When the end command fails or runs into `:end-timeout`, the dispatcher reads
the list again. A session that still runs was not ended, and nothing is
counted. A session that no longer runs was ended, and the ticket is offered
for a restart. `problems` names the failure for 30 minutes in both cases.

`status --format json` carries two lists for whatever starts the sessions:

- `restart`: tickets whose stalled session was ended. Start them again
  although no event moved them. A ticket leaves the list once a session
  works on it again.
- `given-up`: tickets whose sessions stalled `:give-up-after` times with no
  event of the account's own actor in between. Do not start them. The mark
  goes when somebody signs a fact outside `:observed` or migrates the
  ticket, or after `tik dispatch retry`.

Use `:mode :end` only once the starter reads both lists. Otherwise it starts
a given-up ticket again and again.

## Running it

Run one dispatcher per role. A second one for the same state directory
refuses to start and names the first. Begin with `:mode :report` and compare
`stalled` with what the sessions did before you switch to `:end`.

On macOS, a LaunchDaemon that runs as the role's account:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.example.tik-dispatch-worker</string>
  <key>UserName</key><string>worker</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>HOME</key><string>/Users/worker</string>
    <key>PATH</key><string>/Users/worker/.local/bin:/usr/bin:/bin</string>
    <key>TIK_STORE</key><string>work</string>
  </dict>
  <key>ProgramArguments</key>
  <array>
    <string>/Users/worker/.local/bin/tik</string>
    <string>dispatch</string><string>run</string>
    <string>--role</string><string>worker</string>
    <string>--config</string><string>/Users/worker/.config/tik/dispatch-worker.edn</string>
  </array>
  <key>KeepAlive</key><true/>
  <key>StandardErrorPath</key><string>/Users/worker/Library/Logs/tik-dispatch.log</string>
</dict>
</plist>
```

On Linux, a systemd user unit:

```ini
# ~/.config/systemd/user/tik-dispatch@.service
[Unit]
Description=Watch the agent sessions of the role %i

[Service]
Environment=TIK_STORE=work
ExecStart=%h/.local/bin/tik dispatch run --role %i --config %h/.config/tik/dispatch-%i.edn
Restart=always
RestartSec=30

[Install]
WantedBy=default.target
```
