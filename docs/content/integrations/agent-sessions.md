---
title: Agent sessions
description: Watch the agent sessions of a role, end the stalled ones, start and wake what its policy names, and see what each of them is doing.
tags: [dispatch, agents, sessions, launchd, systemd]
---

An agent session can stop working without ending. It stays listed as busy,
holds its place among the sessions an account may run, and its ticket only
shows that nothing happens. `tik dispatch` watches the sessions of one role
in the account that runs them, names the stalled ones and, when told to,
ends them. It can also start, wake and end sessions as the store's
[dispatch policy](/integrations/dispatch-policy/) says.

```sh
tik dispatch check  --role worker --config dispatch.edn   # try each command once, print the verdicts
tik dispatch run    --role worker --config dispatch.edn   # watch until stopped
tik dispatch status --role worker                         # what it last saw
tik dispatch retry <ticket> --role worker                 # forget its stalled ends and last start
tik dispatch adopt  --role worker --config dispatch.edn   # take over from another starter
```

None of them signs an event, and only `run` starts, wakes or ends a session.
`status`, `retry` and `adopt` need no server and no running dispatcher. They find its state by the store
and the role; when the configuration names a `:state-dir`, pass them
`--config` too.

## Configuration

```clojure
;; ~/.config/tik/dispatch-worker.edn
{:mode :report                          ; or :end, or :run
 :list  ["agent-sessions" "list" "--json"]
 :end   ["agent-sessions" "end" "{ticket}"]
 :queue ["build-queue" "--status" "--json"]}
```

| Key | Default | Meaning |
|---|---|---|
| `:list` | required | The command that lists the sessions. |
| `:end` | required | The command that ends the session of `{ticket}`. |
| `:queue` | none | The command that names the processes waiting in a queue. Without it, a session with a running tool call is never ended. |
| `:mode` | `:report` | `:end` ends stalled sessions, `:run` also carries out the store's answer, and `:report` only names what the others would do. |
| `:start` | none | The command that starts, resumes or wakes the session of `{ticket}`. |
| `:readings` | none | The command that prints what only the account knows. |
| `:prompt` | none | The texts a session reads, `{:start … :wake …}`. |
| `:interval` | `"PT1M"` | The time between two looks. |
| `:quiet` | `"PT1H"` | How long a session is silent before it can be stalled. |
| `:hang` | `"PT3H"` | How long a tool call is measured before it can count as hanging. |
| `:busy-cpu` | `60` | The CPU seconds an hour that show a tool call at work. |
| `:together` | `"PT10M"` | Sessions that fell silent within this time of each other form a group. |
| `:give-up-after` | `2` | Stalled ends without progress after which a ticket is given up. |
| `:read-timeout` | `"PT30S"` | The deadline of each command that reads. |
| `:end-timeout` | `"PT5M"` | The deadline of `:end`. |
| `:start-timeout` | `"PT5M"` | The deadline of `:start`. |
| `:echo` | `[[:session]]` | The fact paths a start or an end of a session causes itself. |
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
the list for up to half a minute. A session that still runs after that was
not ended, and nothing is counted. A session that no longer runs was ended, and the ticket is offered
for a restart. `problems` names the failure for 30 minutes in both cases.

`status --format json` carries two lists for whatever starts the sessions. In
`:mode :run` the dispatcher follows both itself.

- `restart`: tickets whose stalled session was ended. Start them again
  although no event moved them. A ticket leaves the list once a session
  works on it again.
- `given-up`: tickets whose sessions stalled `:give-up-after` times with no
  event of the account's own actor in between. Do not start them. The mark
  goes when somebody signs a fact outside `:observed` or migrates the
  ticket, after `tik dispatch retry`, and in `:mode :run` with a new request.

Use `:mode :end` only once the starter reads both lists. Otherwise it starts
a given-up ticket again and again.

## Starting and waking sessions

```clojure
{:mode     :run
 :list     ["agent-sessions" "list" "--json"]
 :end      ["agent-sessions" "end" "{ticket}"]
 :start    ["agent-sessions" "start" "{ticket}"]
 :readings ["agent-sessions" "readings"]
 :prompt   {:start "You work on {ticket}, {title}, as {role}: {why}.\n{request}\n{explain}\n{status}"
            :wake  "{ticket} moved and waits on {role} again: {why}.\n{request}\n{explain}"}}
```

`:mode :run` needs `:start`, `:readings` and `:prompt`. In every look the
dispatcher asks `tik dispatch plan` for its role, carries out the first
action of the answer, reads the session list and asks again. Ends come first,
then sessions that go on, then new starts. Order, limits and slots are the
policy's; the configuration holds none.

With `:start` in another mode, the dispatcher asks as well, and the log and
`status` name what it would do. Without `:start` it never asks.

### The commands

- **`:start`** gets the prompt on standard input. Exit 0 says that the
  session works, 75 that no slot is free, which ends the look. Any other exit
  is a failure, and the last line the command printed is its reason. The
  command has to return once the session runs, and the session must not keep
  the command's output open: a command that runs into `:start-timeout` is
  stopped with every process it started.
- **`:readings`** prints one JSON object:

  ```json
  {"cap": 3, "open": {"site": 4}, "unstartable": {"<ticket id>": "why"}}
  ```

  `cap`, how many sessions the account may run, is required. `open` counts
  the open pull requests per repository; without it, a policy with a limit
  holds new work back. `unstartable` names tickets the account will not
  start. When the command fails, nothing starts or wakes, and ends go on.

### The prompt

A text can hold `{ticket}`, `{title}`, `{role}`, `{why}`, `{request}`, which is
the note of a request with its signer, and `{explain}` and `{status}`, which
are what `tik explain` and `tik status` print. The last two are cut when
they exceed 200 KiB together. The prompt appears in no log.

### When a session starts again

The dispatcher keeps a mark per ticket for the last start, and `status`
lists them. A ticket with a mark is held back until one of these happens:

- an event arrives on the ticket, other than a fact below `:echo`
- a member of the steering role signs a new request for it
- its session was ended because it stalled
- the start failed and `:start` changed, in its words or in a file it names
- somebody runs `tik dispatch retry <ticket>`

| Mark | Meaning |
|---|---|
| `starting` | The command was about to run. |
| `overdue` | The command ran into `:start-timeout`. |
| `started` | The command exited 0. |
| `failed` | The start failed; `why` holds the reason. |
| `asked` | The session was ended because it waited for an answer its ticket does not record. |
| `ended` | The session was ended for another role and is still listed. It goes on once the turn is back. |

A dispatcher that dies during a start finds the mark `starting` and settles
it from the session list: a session in a new process shows that the start
took place, and without one the start is tried again after `:start-timeout`.

A session that is already listed without a mark is left alone. `tik dispatch
retry` continues it.

A blocked session is ended after two looks when it waits for an answer, and
never when it waits for a permission. Record a question on the ticket, or the
answer finds no session. A session that stays on the list after its end is
ended again for the same reason only after a day, or after half an hour when
the end command failed or the dispatcher died while it ran. `tik dispatch
retry` lifts that wait.

### What stops a look

When the session list or the server's answer cannot be read, the answer has an
unknown format or is for another role, nothing is started, woken or ended,
and `problems` names the input.

Each decision is one line in the log: the time, `START`, `WAKE`, `END`, `HELD`,
`REFUSED`, `FAILED` or `PROBLEM`, the ticket and the reason. In the other modes
the lines read `WOULD-START`, `WOULD-WAKE` and `WOULD-END`. A decision that
stands is not repeated.

### Taking over from another starter

Only one program may start the sessions of a role. Run the dispatcher in
`:mode :report` beside the old starter and compare what it would do. Hand it
the other's starts first, as a JSON array on standard input:

```json
[{"ticket": "<ticket id>", "heads": ["sha256-…"], "outcome": "started"}]
```

`outcome` is `started`, `asked`, or `parked` for a stopped session that is still
listed. Each list replaces the marks, so it can be handed over before every
comparison.

To switch:

1. Stop the old starter.
2. Hand over the last list while the dispatcher still runs in `:mode :report`.
3. Wait until `tik dispatch status` shows the marks of that list.
4. Set `:mode :run` and restart the dispatcher.

The third step matters: a dispatcher in `:mode :run` that has marks takes none
over, so it drops a list that no look in `:report` took, and starts again what
the old starter had started since the list before.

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
