---
type: runbook
title: dispatch-policy / :adopted
---

<!--
SPDX-FileCopyrightText: The tik Authors
SPDX-License-Identifier: 0BSD
-->

# dispatch-policy: adopted

A policy ticket is in force once the steering role signed its standing
record and the role it is for. Put the policy for every role in force first:
no role starts anything without it.

```sh
tik new dispatch-policy --title "dispatch policy: every role"
tik dispatch policy set standing --role every-role --ticket <id> '{:limit 5 :holds-new [:worker]}'
```

Then one ticket per role that needs values of its own. Name these roles in
`:own-policies` of the policy for every role, so that a role whose ticket is
damaged stops instead of falling back to the common values.

```sh
tik dispatch policy set standing --role worker --ticket <id> '{:slots 3}'
```

Write with `tik dispatch policy`, not with `tik set`: the command checks the
selectors, the order and the bounds before it signs.
