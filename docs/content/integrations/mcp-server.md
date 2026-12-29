---
title: MCP server
description: The frontier as an agent's gated tool surface, and tik's agent skill, over stdio or HTTP.
tags: [mcp, agents, authorization]
---

```sh
TIK_ACTOR=bot TIK_KEY=~/.config/tik/bot.key tik-server mcp
```

`tik-server mcp` speaks the Model Context Protocol over stdio and exposes one
store as a tool surface. The tools an agent is offered are exactly the
steps the frontier admits for its role at that moment, so the tool list
*is* the authorization boundary.

## One shared server over HTTP

```sh
TIK_ACTOR=bot TIK_KEY=~/.config/tik/bot.key \
  tik-server serve --host 127.0.0.1 --port 7777 --mcp-token-file ~/.local/state/tik/mcp-token
```

`tik-server serve` also speaks MCP on `/mcp` when given a token file, so every
client shares one long-running server instead of starting its own
process. It answers one JSON-RPC message per POST, with JSON, or, when the
request sent log messages and the client accepts `text/event-stream`,
with one event stream carrying those messages and then the response. A
request needs the token as `Authorization: Bearer …`, and one whose
`Origin` is not the server's own is refused, which keeps a web page from
driving the server through DNS rebinding. The token must be an RFC 6750
token (letters, digits and `-._~+/`) of at least 32 characters on the
first line of a file only its owner may access;
`(umask 077; openssl rand -hex 32 > ~/.local/state/tik/mcp-token)` makes
one. A token file its group or others can read is refused at start-up.

A client of the `initialize` handshake gets a session: the answer to
`initialize` carries `Mcp-Session-Id`, and every later request must name
it (`400` without it, `404` for a session that has ended). `DELETE`
ends a session, and `GET` answers `405`, since the server sends nothing
unasked. A 2026-07-28 request needs no session.

Without `--host`, a server offering MCP listens on 127.0.0.1 only, because
`/mcp` writes over plain HTTP; put a TLS proxy in front before offering it
beyond the machine. The board alone keeps listening on every address.

`--surfaces` picks what the server offers: `http` for the read-only board
and its EDN, `mcp` for the tools, or `http,mcp`. Without it, the server
offers `http`, and `mcp` too when a token file or an origin is given.

## Signed connection assertions

```sh
TIK_ACTOR=bot TIK_KEY=~/.config/tik/bot.key \
  tik-server serve --port 7777 --mcp-origin http://127.0.0.1:7777
```

With `--mcp-origin`, `/mcp` also accepts a short-lived assertion signed
by the client's own composite key (`tik key generate`), which proves which actor the connection is
without the server holding that key. `tik mcp-auth` signs one and prints
it as the JSON object of headers that Claude Code's `headersHelper`
reads:

```sh
TIK_ACTOR=alice TIK_KEY=~/.config/tik/alice.key \
  tik mcp-auth --origin http://127.0.0.1:7777
```

```json
{
  "mcpServers": {
    "tik": {
      "type": "http",
      "url": "http://127.0.0.1:7777/mcp",
      "headersHelper": "tik mcp-auth --origin http://127.0.0.1:7777"
    }
  }
}
```

The assertion is the canonical EDN of a map with `:mcp-auth/actor`,
`:mcp-auth/origin`, `:mcp-auth/nonce` (128 random bits),
`:mcp-auth/issued-at` and `:mcp-auth/not-after`, signed with the
composite key under the context `tik-actor-proof`, which no event or
other signature uses, and travels as
`Authorization: tik-mcp-auth <claims>.<signature>`, both parts in
unpadded base64url. The server accepts it when:

- the claims are exactly those five keys in canonical form;
- the origin equals `--mcp-origin` exactly, so an assertion made for one
  server, or for one store of a backend, opens no other;
- it is valid for at most 15 minutes and the server's clock lies between
  `issued-at` and `not-after`, give or take 60 seconds;
- the signature verifies, in process, under a composite key the store's
  `actors` file registers for the claimed actor and grants `tik-event`:
  the key that signs the actor's events is the key that speaks for it.
  An OpenSSH key, or a key an identity binding grants, proves no actor.

Anything else answers `401` with `WWW-Authenticate: tik-mcp-auth` and
the reason as a keyword (`expired`, `wrong-origin`, `unverified`, …), so
a client re-runs its helper and retries. Within its validity an assertion
is a bearer credential reused on every request, which the origin binding
and the short expiry bound; it is never stored and makes no event count.

A request carrying an assertion is answered for the actor it proves:
`tik_next` is that actor's inbox, `tik_explain` and the `work-ticket`
prompt narrow each stage's missing evidence to what that actor provides
and count the rest as hidden, and `tik_actions` lists what the frontier
admits for it. No tool takes an actor argument. The server signs writes
only with `TIK_KEY` as `TIK_ACTOR`, so `tik_new`, `tik_assert` and
`tik_attest` run only for a connection proven as that actor and are
refused for every other. A request holding the bearer token is answered
for `TIK_ACTOR`, as is every request over stdio. Both credentials may be
offered at once.

## Writes signed by the agent

An agent whose key the server does not hold writes in three steps, and
the server never signs for it:

1. `tik_prepare` takes a ticket and one intent, `key` and `value` to
   assert a fact or `claim` to attest. It is refused unless the frontier
   admits the action for the connection's actor, and returns the event
   `tik agent set` or `tik agent attest` would append for that actor,
   with the ticket's current heads as parents: its `id` and its exact
   bytes as `event-base64`. Nothing is written.
2. The agent signs the decoded bytes with its own composite key, and
   `tik key sign` prints the signature in base64:

   ```sh
   printf %s "$EVENT_BASE64" | base64 -d > event
   tik key sign event --key ~/.config/tik/alice.key
   ```

3. `tik_submit` takes the ticket, the `event-base64` and the signature
   in base64. The server recomputes the id from the bytes and stores the
   event and its signature only when the bytes are canonical, every
   parent is present, the signature verifies under a composite key
   `actors` grants the event's actor `tik-event`, that
   actor is the one the connection proved, and `write-policy.edn`
   admits it, which for a gated actor means the frontier at the moment
   of the submit. It answers every verdict; a retry of a stored event
   answers `present`.

Two agents that prepare against the same heads both submit and leave two
heads, which union like any concurrent writes; contention between their
facts derives as `:conflicted`. The same verbs run on the command line,
`tik prepare set <id> k=v --actor A` and `tik submit <id> <event-base64>
<signature-base64> --as A`.

## Prompt

The prompt `work-ticket` takes a `ticket` (an id, or a prefix naming one
ticket) and hands the agent the ticket's frontier as `tik_explain`
derives it, with the runbook of the first frontier stage that names one,
read from the store. `completion/complete` offers the ids of the open
tickets that start with what was typed.

## Agent skill

The server serves tik's agent skill, the repository's `skills/tik/` tree
as built into the binary, through the MCP Skills extension
(`io.modelcontextprotocol/skills`):

- `skills/list` and `skills/get` return the skill's entry: its
  frontmatter and a manifest listing every file with its sha256 digest
  and size.
- `resources/read` serves the files under `skill://tik/<path>`. A client
  without the extension sees them as ordinary resources, and the server
  instructions name `skill://tik/SKILL.md`.
- A URI that names no file of the manifest answers `-32602` with
  `Resource not found` and the URI in `data`: the files are held in
  memory by their exact URI, so a `..` or `.` segment, an empty segment
  or an escaped character never reaches a file system.

The extension's digests only show that a file matches the manifest, and
whoever runs the server writes both. tik therefore signs the manifest
with `TIK_KEY` as `TIK_ACTOR`, in the SSHSIG namespace
`tik-skill-manifest`, and puts the signature in the entry's `_meta` under
`wtf.metio/skill-manifest`. Without a key, that marker says
`"signed": false` and why. A composite key in `TIK_KEY`, which every
write needs, cannot make that SSHSIG signature, so such a server serves
its manifests unsigned and says so. `tik skill verify` checks a server against the
store's `actors` file:

```sh
tik skill verify http://127.0.0.1:7777/mcp --token-file ~/.local/state/tik/mcp-token
```

It checks the signature, then reads every file and compares its bytes,
and the SKILL.md frontmatter, with the manifest. It exits 1 for an
unsigned manifest, a signature no registered actor made, or any file
that differs. Given a saved `skills/list` or `skills/get` response
instead of a URL, it checks the signature alone. It accepts signatures in
the namespaces `tik-skill-manifest` and `kajero-skill-manifest`, and a
manifest that lists more than 512 files, declares a skill over 16 MiB,
names an entry URI other than the skill's `SKILL.md` or lists a file of
another skill is malformed.

The signed bytes are the manifest in a fixed form, one line each:
`skill-manifest v1`, `skill <SKILL.md URI>`, then
`file <digest> <size> <URI>` per file in URI order, each line ending in
a newline. The form leaves out the frontmatter, which a client compares
against the signed SKILL.md bytes, and binds no server version, so an
older signed manifest still verifies until its signer is removed from
`actors`.

The server speaks both MCP eras: the `initialize` handshake of revisions
up to 2025-06-18, and revision 2026-07-28, whose every request carries
its version and capabilities in `_meta`. Claude Code lists a server's
skills only over 2026-07-28. Over HTTP, a 2026-07-28 request must repeat
its version, method and resource or tool name in the
`MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name` headers, and is
refused with `400` when they differ from the body.

Over stdio, each request runs on a thread of its own and answers
arrive in the order the requests finish, so match an answer to its
request by `id`. Tool calls still run the CLI one at a time.
`notifications/cancelled` naming a request that waits for its turn stops
it: it runs nothing and is answered nothing. A cancellation never
interrupts a CLI run that has begun; once you have cancelled a write,
check with `tik_explain` whether it landed, since no answer will say so.
A CLI run longer than four minutes is stopped, and its call answers an
error saying so. A write stopped that way may have landed in whole or in
part, so check it with `tik_explain` too. A script that pipes its
requests into `tik-server mcp` and closes stdin reads every answer: the server
waits for every request it accepted, each bounded by a five-minute
deadline, before it exits.

Over HTTP, at most 64 requests run at once (one more is answered with
HTTP 503) and each has the same five-minute deadline. A request of a
legacy session, opened with `initialize`, is cancelled by a
`notifications/cancelled` sent with that session's `Mcp-Session-Id`, as
over stdio. A 2026-07-28 request carries no session, so each runs in a
scope of its own: two clients may both send request 1 at once, and no
notification can cancel either; such a request runs until it ends or its
deadline passes. The server offers
logging: after `logging/setLevel`, or with the log level
in a 2026-07-28 request's `_meta`, a refused tool call is sent as a
`warning` and what a successful call printed on stderr as a `notice`.

A message is one JSON object of at most 1 MiB in valid UTF-8, read
strictly: a key named twice, text after the value or invalid UTF-8
answers a parse error (`-32700`) whose `data.rule` names the rule,
without quoting the input. Over HTTP a body over the limit answers
`413`, and a request whose bearer token or connection assertion does not
hold answers `401` before any of its body is read; over stdio a longer line answers `-32700`, is refused without
being held in memory, and the next line is read as usual. A request
without `"jsonrpc": "2.0"`, a string method and a string or integer
`id` answers `-32600`, an unknown method `-32601`, and an unknown tool
or `arguments` that are not an object `-32602`. A tool that runs and
fails, such as a refused assertion, answers in its result with
`isError`, as does a call whose arguments do not fit the tool's input
schema: a missing or blank required argument, one of the wrong type, or
one the tool does not take. A notification, a message without an `id`,
runs nothing and gets no answer (`202` over HTTP).

## Why the boundary holds

An agent's permission to act is derived from the same guards a person's
is. A step whose `:signed-by` names a role the agent is not in never
appears as an available tool, and calling it anyway is refused with the
derived reason rather than a generic denial.

That matters because the alternative — telling a model in its prompt what
it may not do — is enforcement by cooperation. Here the check happens
where the answer is computed, and it produces the same reason string a
person would see.

## Accountability

Every write the agent makes is an ordinary signed event with the agent's
own actor identity. The log therefore distinguishes what a person claimed
from what an agent claimed, permanently and without a separate audit
trail. `tik causal` names the events behind each reached stage, so a
conclusion an agent contributed to can be traced to the evidence it
supplied and the key that signed it.

## Task specifications from guards

An agent asking "what should I do?" gets the same structured answer every
other lens renders:

```sh
tik explain 3184 --actor bot --edn
```

Each missing step carries its path, its schema, and who may satisfy it —
which makes an acceptance criterion out of a guard, rather than out of a
sentence somebody wrote in a ticket description.
