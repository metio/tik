---
title: Claude Code skill
description: Install the tik skill so Claude drives a store correctly — recording evidence and letting stages derive, instead of setting statuses.
tags: [claude, skill, plugin, agents]
---

Install the tik skill into [Claude Code](https://claude.com/claude-code)
and Claude gains working knowledge of tik: it recognises a store, records
facts with `tik set` rather than inventing a status field, reads
`tik explain` before asking a person anything, and authors process
definitions whose stages derive from evidence instead of listing
activities.

That last part is the reason the skill exists. The failure mode for any
model writing a tik process is a task list wearing a process costume —
stages named after activities, with nothing following from anything. The
skill carries the design law that rules it out, along with the closed
guard vocabulary and the authoring loop that checks the result.

The skill lives in this repository under `skills/tik/`, packaged as a
Claude Code plugin by the manifests in `.claude-plugin/`.

## Install

Add this repository as a plugin marketplace, then install the plugin:

```text
/plugin marketplace add metio/tik
/plugin install tik@tik
```

Claude activates the skill whenever a repository holds a `tickets/` or
`.tik/` directory, an `actors` registry, or `processes/*.edn` — or when
you mention tik, tickets, processes, or stages.

## From the MCP server

A tik MCP server also serves the skill, through the MCP Skills extension
(`io.modelcontextprotocol/skills`). With the server registered, Claude
Code v2.1.331 or later lists the skill as `<server>:tik`, for example
`tik:tik`, and loads the copy built into that server, so it matches the
server's version without a plugin install. Claude Code lists MCP skills
only over MCP revision 2026-07-28, which `tik-server mcp` and `tik-server serve` speak.
See [MCP server](/integrations/mcp-server/#agent-skill) for how the
manifest is signed and checked.

## What it grants Claude

The skill teaches the CLI surface and the model behind it:

- **The daily loop** — `tik ls`, `tik next`, `tik new`, `tik set`,
  `tik explain`, `tik status`, and the selector grammar for filtering a
  board.
- **Corrections** — retract, dispute, and the fact that a dispute is
  answered only by a *different* value, so Claude does not try to clear
  one by retyping the same fact.
- **Authoring** — `tik author`, the guard vocabulary, and the lint,
  simulate, and test loop that proves a definition before a real ticket
  depends on it.
- **The one design law** — a stage is defined by what must be TRUE to
  reach it, never by who moved what.

It also knows when *not* to act: an unreachable step in `explain` means
waiting is pointless and the definition or the role register needs
fixing, not patience.

## Hearing about changes

`tik-server notify` runs a local notifier that re-derives and verifies every
ticket whose log changed and pushes a hint of each stage change to the
sessions that asked for it, over a Unix socket only your user can reach:

```sh
tik-server notify --config ~/.config/tik/notify.edn
```

```clojure
{:stores {"metio" "~/git/github.com/metio/.tik"}
 :window "PT5S"
 :sinks [{:store "metio" :where "stage=:asked"
          :command ["notify-send" "tik" "{line}"]}]}
```

A Claude Code session subscribes by running `tik-server notify watch` under the
Monitor tool, which feeds each output line back to Claude:

```sh
tik-server notify watch --store metio --where "fact:request.from=infra.run"
```

Each line is one JSON hint naming the store, the ticket, its title, the
stages it left and entered, and the actor of the event that moved it. A
hint holds no fact values and is never evidence: Claude re-derives with
`tik status` before acting on it. A write lands its event before its
signature, so a `waits for a signature` line in the notifier's log usually
is a write in progress, and the hint follows once the signature lands. When
no hint follows, the signature never arrived.

A wait on a fact that moves without moving a stage, such as a pull request
leaving the merge queue, names the fact with `--facts`:

```sh
tik-server notify watch --store metio --where "fact:pr.url" --facts merge.queue,merge.commit
```

The subscriber then also receives a hint when one of those facts changes
(asserted, changed, retracted, disputed), with `"facts":
["merge.queue"]` naming which of them did and `from` equal to `to` when no
stage moved. A path covers the facts below it, so `--facts merge` wakes on
`merge.queue` and `merge.commit` alike. The hint names the fact, never its
value, and comes only from events whose signatures verify, like every other
hint. A subscriber without `--facts` receives exactly the stage hints it
always did. A notifier too old to route fact changes acknowledges the
subscription without naming the facts, and `tik-server notify watch --facts`
refuses to run against it. A configured sink takes the same list as
`:facts ["merge.queue"]`, and `{facts}` in its command names the changed
ones. The decision is [ADR 0049](/decisions/0049-a-bridge-commits-what-it-wrote-and-a-hint-may-name-changed-facts/). `tik-server notify channel` delivers the same
hints as a Claude Code channel to a session started with
`--dangerously-load-development-channels server:<name>`. The channel
speaks only the legacy `initialize` handshake and answers `server/discover`
with -32601. It reads at most 1 MiB per stdin line, like `tik-server mcp`: a
longer line, or one that is not valid JSON, answers a parse error (-32700)
whose `data.rule` names the rule, and the next line is read. Hints sent while
nobody was subscribed are not replayed, so keep a slow fallback poll. The
decisions behind this are in [ADR 0040](/decisions/0040-a-notifier-pushes-hints-not-evidence/).

## For agents generally

The skill is one surface over a derivation every tool can read. The gated
agent commands enforce the same boundary without any prompt-side
cooperation:

```sh
tik agent actions 3184 --actor bot
tik agent set 3184 severity=:high --actor bot
```

An agent sees only what the frontier admits for its role, and anything
else is refused with the derived reason. Because the boundary is the
derivation rather than an instruction, it cannot be talked around.

This site also publishes `/llms.txt` and `/llms-full.txt`, so a model can
read the documentation directly.
