---
title: Upgrading
description: What an operator has to do when a release changes how tik is run.
tags: [upgrade, operations]
---

Releases that need nothing from you have no entry here; the release notes
list every change.

## 2026.11.30

`tik rederive --serve` binds 127.0.0.1 unless `--host` names another
address. A service that other machines reach, or one running in a
container, stops answering them until it is started with
`--host 0.0.0.0` (or the address it should listen on):

```sh
tik rederive --serve --port 7788 --host 0.0.0.0
```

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
