---
title: Integrations
description: Agent surfaces and machine-readable views of a tik store.
---

A tik store is meant to be read by tools as readily as by people. Every
lens takes `--edn` or `--format json`, `tik-server serve` publishes
`/tickets.edn`, `/board.edn` and `/explain/<id>.edn`, and the frontier doubles as an
agent's authorization boundary.

- [Claude Code skill](/integrations/claude-code/) — install the plugin and
  Claude drives a store correctly, recording evidence rather than setting
  statuses.
- [Local service](/integrations/local-service/) — the board, MCP, the
  bridges, backend and notify from the native binary, under systemd.
- [Agent sessions](/integrations/agent-sessions/) — watch the agent sessions
  of a role in the account that runs them, and end the stalled ones.
- [Dispatch policy](/integrations/dispatch-policy/) — decide with signed
  records what each role's dispatcher starts, and ask the server for it.
- [MCP server](/integrations/mcp-server/) — the frontier as a gated tool
  surface over stdio.
- [Clojure library](/integrations/library/) — read, verify and derive one
  ticket in process from a JVM, babashka or native program, read-only.
- [GitHub Actions](/integrations/github-actions/) — failed workflow runs as
  tickets, one per failure streak, with `tik stats` for per-repository
  metrics.
- [GitHub pull requests](/integrations/github-pull-requests/) — open
  tickets follow their pull requests: a change to the pull request or to
  the ticket's own events re-runs the ticket's probe, so agents wait on
  the derived stage instead of polling GitHub.
- [GitLab pipelines](/integrations/gitlab-pipelines/) — failed pipelines as
  the same tickets, through an SSH port forward when the API only listens
  on its own host.
- [Redmine](/integrations/redmine/) — Redmine issues mirrored as tickets,
  with their history, so local work and remote tickets sit in one store.
- [Odoo](/integrations/odoo/) — Odoo project tasks mirrored as tickets,
  with their history from the chatter.
