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

## Membership lives in the register

A definition declares which roles exist and who starts in them. The store's
role register decides who is in one now. The register is a ticket of the
built-in `role-register` process, and every change to it is an event signed
by one of its authorities:

```sh
tik register init --key ~/.ssh/id_ed25519_sk   # once: you become its authority
tik roles                                     # who gates what, with effective members
tik roles add approver carol
tik roles remove approver bob
```

`tik register init` names its keys as the register's authorities in the
register's first event, the genesis, and signs the genesis with every one of
them. It declares you human, imports an existing `roles.edn`, and writes the
register's id to the `role-register` file in the store root. From then on
`roles.edn` is no longer read. `--dry-run` prints the register id, the root
fingerprints and what would be imported, and writes nothing. The id is a
function of the root keys, so the same keys always name the same register.
A security key (`sk-ssh-ed25519@openssh.com`) becomes an authority whose
edits count only with a touch.

The register overrides a definition role by role, and takes effect on
in-flight tickets immediately — no version bump, no `reprocess`. That is
what makes a departure actually remove authority and a hire actually confer
it, rather than leaving a departed member able to sign every ticket minted
before they left. Overriding is whole-role: the register's entry replaces
the definition's members for that role rather than merging with them,
because a departure has to be expressible.

An edit counts only when an authority in force among the edit's own
ancestors signed it under its own actor name. The keys come from the
register alone, so a line added to `actors` creates no authority. Removing
an authority revokes its edits that the removal did not see, however they
are dated. Two concurrent edits of one role resolve to the members both
name. `tik register show` lists the authorities, the humans, the roles and
every edit that does not count, with the reason.

Membership is resolved at the instant a command evaluates at, so
`tik status <id> --at <instant>` reads the register as it stood then.

### Roles for humans

A role may say which actors it admits:

```clojure
:process/roles {:maintainer {:members [] :admits :humans}
                :dispatch {:members [] :admits :agents}}
```

`:humans` admits only actors the register declares human, `:anyone` admits
every actor, and `:agents` marks a role meant for agents. A role's kind is
store-wide: the strictest declaration in any definition the store holds wins,
and `tik lint` warns when definitions disagree. A role no definition
declares counts as `:humans` for the register's members, so the register
cannot put an agent into a role nobody opened to agents; the members a
definition itself lists still count.

```sh
tik register humans add marisol ~/keys/marisol.pub   # declare a human and her keys
tik register authorities add marisol ~/keys/marisol_sk.pub
```

Every actor the register does not declare human is an agent. `tik roles add`
refuses to put an agent into a humans-only role, and resolution drops one
that an edit put there anyway.

A definition that declares a role `:admits :humans` also asks for proof that
the human wrote the fact. On its own tickets, a fact discharges a
`[:signed-by <role> <path>]` guard only from an event signed by a key the
register pins for the asserting actor in `[:register :humans]`. A fact
without that signature, or signed by a key only `actors` grants, stays on
the ticket and fails the guard with the reason `:role/unauthenticated`;
`tik explain` names it, and re-asserting the fact signed with the pinned key
discharges it. `tik sign <id>` adds the signature to your own events that
lack one. Definitions that declare no `:admits` derive as before, and so does
every definition in a store without a register.

Small roles are cheap: a role needs no definition change beyond the guard
that names it, and adding a member is one signed edit, so prefer a role per
capability (`dns-approver`, `release-signer`) to one broad role.

### Pinning the root

```sh
tik register pin          # print the root fingerprints
tik register pin --yes    # after comparing them with ssh-keygen -lf <key>.pub
```

The pin lives in `$XDG_CONFIG_HOME/tik/register-pins.edn`, outside the store.
A register whose roots differ from the pin refuses every derivation, and so
does a `role-register` file naming a register the store does not hold.
`tik verify` fails a store holding a register the file does not name, so
deleting the file does not hide the register from an audit.

### Stores without a register

A store with neither a register nor `roles.edn` derives under the members its
definitions declare. A store that keeps an unsigned `roles.edn` derives under
it as before until `tik register init`; `tik roles add` and `remove` no
longer write it.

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

The fix is `tik roles add`, or a definition that does not demand a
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
