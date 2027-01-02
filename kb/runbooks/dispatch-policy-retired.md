---
type: runbook
title: dispatch-policy / :retired
---

<!--
SPDX-FileCopyrightText: The tik Authors
SPDX-License-Identifier: 0BSD
-->

# dispatch-policy: retired

A retired ticket holds no policy any more. Take the role off `:own-policies`
in the policy for every role first, or the role stops for lack of its own.

```sh
tik dispatch policy retire --role worker
tik dispatch policy retire --ticket <id>    # one of two tickets for a role, or a broken one
```

The command sets all four records to `:retired`, the role last. Until the
last of them is signed the role starts nothing.
