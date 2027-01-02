---
title: Roles and authority
description: Who may sign what, and keeping membership current without re-pinning every ticket.
tags: [roles, authority, signatures, separation-of-duties]
---

A role is a name a definition uses in its guards. Membership is store
state that decides who is in that role today.

## Declaring a role

```clojure
:process/roles
{:triager {:members ["seb"]}
 :approver {:members ["alice" "bob"]}}
```

Guards refer to the name:

```clojure
:guards [[:signed-by :triager [:category]]]
```

That guard holds when the fact at `[:category]` was asserted by a member of
`:triager`. It is a statement about evidence — who put this claim on the
record — rather than a permission check performed somewhere else.

## Whom a role admits

`:admits` says whether the members of a role are people, agents or either:

```clojure
:process/roles
{:maintainer {:members [] :admits :humans}
 :worker     {:members [] :admits :agents}
 :supervisor {:members [] :admits :anyone}}
```

Under a role register a role that admits `:humans` counts only members the
register declares human, each with the fingerprints of their keys. An
agent in such a role counts for nothing, even when an authority signed it
in. A role whose definition does not say whom it admits is read as
`:humans`, so a forgotten declaration keeps agents out. When definitions
of one store disagree about a role, the strictest declaration decides and
`tik lint` names them.

On the tickets of a definition that reserves a role for `:humans`, a fact
counts for that role only when a key the register pins for its author
stands behind it: the key that signed the fact, or the key that signed a
delegation covering it, as `tik review --batch` writes one. A fact signed
by another key stays on the ticket, and `tik explain` asks its author to
assert it again:

```console
fact [:sign-off] counts for role :maintainer only when "alice" signs it with a key the role register pins for them
```

What a migration anchor vouches for never counts in such a role, so a
ticket that moves to a definition with `:admits :humans` needs those facts
asserted again.

Without a role register `:admits` decides nothing.

## Membership lives in the role register

A definition declares which roles exist and who starts in them. The
store's role register decides who is in one. It is a ticket of the store,
so every change of membership is a signed event with an author and a date:

```sh
tik roles                          # where roles come from, and who gates what
tik roles add approver carol --key K --touch-key T
tik roles remove approver bob --key K --touch-key T
```

An edit counts only when an authority of the register signed it, with a
touch of the security key where the register names one for that authority.
The authorities are keys written in the register's first event, and the
ticket's id is derived from them, so a line in `actors` makes nobody an
authority. `tik roles` refuses an edit that would not count.

A change takes effect on in-flight tickets immediately — no version bump,
no `reprocess`. That is what makes a departure actually remove authority
and a hire actually confer it.

The register's entry replaces the definition's members for that role
rather than merging with them, because a departure has to be expressible.
The first `tik roles add` on a role says so. A role the register does not
name keeps the members its definition declares.

A derivation at a past instant (`--at`) reads the register as it stood at
that instant.

### Where a store's roles come from

| The store holds | Roles come from |
| --- | --- |
| a `role-register` file, or the reader pins a register's roots | the role register |
| only a `roles.edn` | that file, which nobody signed; `tik roles` says so |
| neither | the definitions |

A store that names a register which is missing, or whose first event is
not signed by every root, derives nothing. It never falls back to
`roles.edn`, since that would let whoever can delete a file decide who
holds a role. A `roles.edn` beside a register is ignored with a note.

A `roles.edn` maps each role to its members, and is edited as a file:

```clojure
{:approver {:members ["alice" "carol"]}}
```

[The role register](/cli/administration/#the-role-register) shows how to
create one from it.

## Separation of duties

Two guards express the common controls without a policy engine.

**Four eyes.** `:different-person` holds when two facts are present and
were asserted by distinct actors:

```clojure
[:different-person [:proposal] [:approval]]
```

Nobody approves their own proposal, and `explain` says so by name when
they try — the reason carries the actor whose signature already counted,
so anyone else re-asserting one path breaks the tie.

**Fresh evidence.** `:attested-within` holds when an attestation of a claim
exists and is recent enough:

```clojure
[:attested-within {:claim :ci-green} "P7D"]
```

A replayed attestation from last month is cryptographically valid and
fails this guard honestly, which is exactly the distinction a stale-evidence
control needs.

## An empty role is a dead end

A role with no members can never sign, so every stage behind it is
unreachable. `explain` says that rather than leaving somebody waiting:

```console
To reach :approved (unreachable):
  ⊘ fact [:sign-off] must be asserted by a member of role :auditor
      — nobody can ever do this
```

The fix is a member in the role register, or a definition that does not demand a
signature nobody can give.

## Signing

Authority only means something once writes are signed. Register a signer
once, then let every write carry authorship:

```sh
tik actor add alice ~/.config/tik/id_ed25519.pub
export TIK_KEY=~/.config/tik/id_ed25519
```

Signatures are detached sidecars from `ssh-keygen -Y`, checked by
`tik verify` with stock OpenSSH. A signature is an authorship claim, which
is why `tik sign` refuses to sign somebody else's events.
