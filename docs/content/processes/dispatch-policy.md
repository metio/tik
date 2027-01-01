---
title: "dispatch-policy"
description: "A tik process with 2 stages"
tags: [process, library]
---

## Identity

A definition is named by its content, so this address is what a
ticket pins and what a consumer checks against:

```text
sha256-eac8441806a40b88d966258f06a33ea42127b49509a98f7aefbb904a82c17f98
```

## Shape

```text
● adopted ★   ⊢ ✎supervisor · ✎supervisor

● retired ★   ⊢ dispatch.standing = retired · ✎supervisor · dispatch.override = retired · ✎supervisor · dispatch.first = retired · ✎supervisor · dispatch.role = retired · ✎supervisor
```

## Roles to fill

Every role ships empty, so adopting a process never inherits
somebody else's org chart. Name yours with `tik roles add <role> <actor>`.

- `supervisor` — empty

## Facts it records

| Path | Shape |
| --- | --- |
| `dispatch.first` | `[:or [:vector {:max 20} :map] [:enum :retired :repairing]]` |
| `dispatch.override` | `[:or :map [:enum :retired :repairing]]` |
| `dispatch.role` | `:keyword` |
| `dispatch.standing` | `[:or :map [:enum :retired :repairing]]` |

## Stages

### `adopted` · sticky

Once reached it stays reached: the fold carries it forward, so later
evidence cannot take it away.

Reached when:

- `dispatch.standing` was asserted by a member of the `supervisor` role
- `dispatch.role` was asserted by a member of the `supervisor` role

Runbook: `kb/runbooks/dispatch-policy-adopted.md`

### `retired` · sticky

Once reached it stays reached: the fold carries it forward, so later
evidence cannot take it away.

Reached when:

- the fact `dispatch.standing` equals `:retired`
- `dispatch.standing` was asserted by a member of the `supervisor` role
- the fact `dispatch.override` equals `:retired`
- `dispatch.override` was asserted by a member of the `supervisor` role
- the fact `dispatch.first` equals `:retired`
- `dispatch.first` was asserted by a member of the `supervisor` role
- the fact `dispatch.role` equals `:retired`
- `dispatch.role` was asserted by a member of the `supervisor` role

Runbook: `kb/runbooks/dispatch-policy-retired.md`

## Take it

```sh
tik adopt processes/dispatch-policy.edn```

The definition and its runbooks are copied into your store, and the
publisher's signature travels with them when a key in your `actors`
verifies it.

Read the stages before you adopt: they say who has to sign what,
which is a decision about your organisation.
