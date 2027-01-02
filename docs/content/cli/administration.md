---
title: Store administration
description: Identity, roles, verification, migration, storage backends, and alerts.
tags: [cli, verify, roles, migration, effects]
---

## Identity

```sh
tik actor add alice ~/.config/tik/id_ed25519.pub
tik sign 3184
tik witness 3184
```

`actor add` registers a signer in the store's allowed-signers registry. An
actor name is letters, digits and `._@+-`, or a canonical SPIFFE ID
`spiffe://<trust domain>/<path>`, at most 1022 bytes, and the key file
holds one OpenSSH public key on one line; anything else is refused, because
the name and key are written verbatim into the registry, where `*`, `?`,
`!` and `,` are principal patterns and a line break starts another grant.
A SPIFFE ID needs a path, and one that is not canonical (an uppercase trust
domain, a trailing slash, percent-encoding) is refused, not normalised. A
rung-2 binding (`tik bridge oidc`, `tik bridge workload`) whose actor or key
fails the same check grants nothing.

The registry may also be edited by hand, with OpenSSH's allowed-signers
options. tik reads Ed25519 signatures in process and honours them as
`ssh-keygen` does: `namespaces="…"` is a pattern list where `*` and `?` are
wildcards and a matching `!pattern` refuses, a `cert-authority` line never
accepts a direct signature by the CA key, and a line with an option OpenSSH
does not know grants nothing. A line carrying `valid-before` or
`valid-after` depends on the time of the check, so `verify` hands it to
`ssh-keygen`, and reports the signature unchecked on a host without one.

A hardware security key works as a signer too. Generate a key that lives
on the device, register its public half, and point `TIK_KEY` at the key
handle; every signature then needs a touch, and with `-O verify-required`
the device PIN as well:

```sh
ssh-keygen -t ed25519-sk -O verify-required -f ~/.config/tik/id_ed25519_sk
tik actor add alice ~/.config/tik/id_ed25519_sk.pub
```

tik verifies these signatures in process and counts one only when the
device reports that a user was present, a flag inside the signed bytes.
`ssh-keygen -Y verify` accepts a security-key signature made without a
touch, so `verify` and the bundle's `verify.sh` read the flag themselves.
That holds for an ECDSA security key (`ecdsa-sk`) too: tik reads its flag
in process, and only a touched signature is passed on to `ssh-keygen` for
the cryptographic check.

### Composite keys

Every event tik writes carries one post-quantum signature: an RFC 10073
composite of ML-DSA-87 and ECDSA P-384 (`id-MLDSA87-ECDSA-P384-SHA512`),
which counts only when both halves verify. A write needs a composite key
in `TIK_KEY` or `--key`, and refuses before it stores anything when there
is none, when the file holds an OpenSSH key, or when signing fails:

```sh
tik key generate ~/.config/tik/key > key.pub
tik actor add alice key.pub --namespaces tik-event
tik actor check
export TIK_KEY=~/.config/tik/key TIK_ACTOR=alice
```

The signature is a sidecar `<event-id>.csig.<fingerprint>` beside the
event, over the event's stored bytes under the context `tik-event`; the
fingerprint is the hex SHA-256 of the composite public key. `tik verify`
counts it when `actors` registers that key for the event's own actor
with `tik-event`, and names the rule a sidecar breaks otherwise: a key
`actors` does not register, one registered for another actor or without
`tik-event`, or a signature that does not verify under the key it names.

Every other object tik signs is signed with the composite key too, each
under its own context: a published definition under `tik-process`, a
witness mark under `tik-witness` and a skill manifest under
`tik-skill-manifest`. A signature of one context never verifies under
another, so a key granted `tik-process` alone publishes definitions and
signs no events. `tik verify` still reads the SSHSIG signatures of stores
that have not migrated: `.sig.` definition signatures, `.witness.` marks
and skill manifests in briko's `skill-manifest-v1` format.

`key generate` writes one new file, a PEM `PRIVATE KEY` (PKCS#8 with the
composite OID) readable by its owner only, and prints its public key line,
`mldsa87-p384 <base64>`, with the fingerprint on stderr. It never replaces
an existing file. `tik key public <file>`, or `tik key public` with
`--key` or `TIK_KEY`, prints the line again. `tik key sign <file>` signs
the bytes in a file, the event `tik prepare` printed, under `tik-event`
with the key `--key` or `TIK_KEY` names, and prints the signature in
base64 for `tik submit`. Reading a key file is refused
when group or others may read it, when it is a symbolic link, and when it
holds anything but a composite key: an OpenSSH key of any type, including
`ecdsa-sha2-nistp384`, is not one, because neither half of a composite
key may be used on its own.

A composite key is registered in `actors` as

```text
alice namespaces="tik-event,tik-process" mldsa87-p384 <base64> [comment]
```

The namespaces are listed exactly, each one of `tik-event`, `tik-process`,
`tik-witness`, `tik-anchor`, `tik-skill-manifest`, `tik-evidence-bundle`
and `tik-actor-proof`. A pattern such as `tik-*` is refused, so a key
signs witness marks or anchors only when its line names `tik-witness` or
`tik-anchor`. A composite line with any other option, a pattern, an
unknown namespace, a principal list, or a malformed key grants nothing,
and neither does a key named on more than one line. `actor add` refuses
each of these before writing, and `actor check` reports every such line
in a hand-edited registry and exits 1. OpenSSH skips composite lines as
keys it cannot read, so the file keeps working for SSH signatures.

Exporting `TIK_KEY` signs every write as it happens; `sign` adds your
composite signature to your own earlier events that carry none, and only
your own — signing somebody else's would assert something false. Given an
OpenSSH key, `sign` writes an SSHSIG `.sig.` sidecar instead, the last
classical signature an event receives before a store migrates.

`witness` marks every head of a ticket with a witness key, and one mark
timestamps the entire ancestry beneath it. The mark is a sidecar
`<head>.cwitness.<fingerprint>` holding the canonical EDN
`{:witness/ticket … :witness/head … :witness/at … :witness/signature …}`;
the signature covers the rest of the map, so the instant cannot change
without the key. A witness key is dedicated: `verify` counts its mark
only when `actors` grants the key `tik-witness` and nothing beyond
`tik-witness` and `tik-anchor`, so a key that signs events cannot witness
them.

```text
w namespaces="tik-anchor,tik-witness" mldsa87-p384 <base64>
```

## Roles

```sh
tik roles
tik roles add triager alice --key K --touch-key T
tik roles remove triager bob --key K --touch-key T
```

A process definition declares which roles exist and who starts in them; the
store's role register decides who is in one, for every ticket at once. Use
it for a hire or a departure — it takes effect on in-flight tickets
immediately, with no definition version bump and no per-ticket migration.
See [Roles and authority](/authoring/roles-and-authority/).

`add` and `remove` sign an edit of the register with an authority's
composite key, `--key` or `TIK_KEY`, and with the security key the
register names beside it, `--touch-key` or `TIK_TOUCH_KEY`. They write
nothing and exit 1 when the key is no authority's, when the touch is
missing, when an agent would enter a role reserved for humans, and while
the store has no register.

### The role register

`tik register init` creates the register, imports `roles.edn` and takes
the register into use. The keys it names are its roots, all of the actor
who runs it. Two are advisable, one of them kept offline, so that losing
one does not lock the store's roles:

```sh
tik register init --dry-run \
  --key daily.key  --touch-key daily-touch.pub \
  --key backup.key --touch-key backup-touch.pub
```

Before the first run:

- `actors` registers every composite key and every security key for that
  actor with `tik-event` (`tik actor add`).
- A definition declares whom each role admits. A member of `roles.edn` who
  would never count, such as an agent in a role that does not say
  `:admits :agents` or `:anyone`, makes `init` refuse and name the role.
  `--human alice=<fingerprint>` declares another person; the actor who
  runs `init` is declared with the root keys.

`--dry-run` prints the register's ticket, its roots, its members and what
would be refused, writes nothing, and exits 1 when something would be.
`--threshold N` asks for N authorities on a change of the authorities
themselves; role edits always take one. Run `init` again with the same
keys and flags to complete a run that stopped part way. `init`
changes nothing an authority already signed: it refuses when the register
declares other humans, authorities or members than its flags and
`roles.edn` give, and when `:register-root` on this host pins another
register.

In a store on disk `init` then writes the file `role-register`, pins the
roots for this host and removes `roles.edn`. In a replica it writes the
register's events, which `tik sync` sends to the server, and prints the
three steps the server's operator takes; `roles.edn` governs until then.

```sh
tik register pin
tik register pin --root <fingerprint>,<fingerprint>
```

`pin` records the register's roots as `:register-root` of the store in
`stores.edn`. From then on a store that shows another register, or none,
is refused. Without `--root` it takes the roots the store shows and prints
them; compare them with the authorities' keys.

`tik verify` checks the register with the rest of the store.
`--expect-register-root <fingerprint>,…` pins the roots for one run.

| It finds | It reports |
| --- | --- |
| a genesis some root did not sign | failure |
| an edit under an authority's name without that authority's signature or touch | failure |
| an authority's edit that puts an agent into a role reserved for humans | failure |
| a second register ticket; `tik quarantine` moves one out | failure |
| a register the `role-register` file does not name, or a file naming none | failure |
| an edit that is not in force yet, because it or one it builds on is dated ahead of the clock | note |
| roots that differ from the pin | failure |
| a register without a pin, with its roots | note |
| an edit by somebody who is no authority | note |
| a `roles.edn` nobody signed, or one beside a register | note |

The admission gate refuses an edit the register would not count, the
creation of a register without its signed genesis, and a second register
while the store uses one. A register somebody else created before yours
changes nothing: only the pin or the `role-register` file takes one into
use.

## Published definitions

```sh
tik process sign support-request
echo '{:pin :published-by-another}' > definitions.edn
```

A ticket is judged by the definition it pins, so a store whose `actors`
file registers an actor pins only published definitions: `tik new`, `tik_new` over MCP,
`rollout`, `recur`, `reprocess --apply` and the bridges that open tickets
refuse a definition that no registered actor has signed with
`tik process sign`, and write nothing. `process sign` signs the archived
`processes/by-hash/<hash>.edn` with the composite key under `tik-process`
and writes `<hash>.csig.<fingerprint>` beside it; the signature counts for
the actor `actors` grants that key with `tik-process`. Signing covers one content hash, so
an edited definition is unpublished until it is signed again. A server's
admission gate applies the same rule to every create and re-pin a client
submits, so a hand-composed event that pins an unpublished definition is
refused there as well; `tik submit`, `tik import --verify` and `tik admit`
judge it the same way. History a store already holds is not judged again
under a later `definitions.edn`.

`definitions.edn` in the store root states the rule explicitly:

| `:pin` | A ticket may pin a definition that |
| --- | --- |
| `:any` | exists; for a store that does not sign its definitions |
| `:published` | a registered actor has signed |
| `:published-by-another` | a registered actor other than the one minting has signed |

Without the file, a store whose `actors` file registers an actor requires
`:published`, and any other store requires nothing, since no signature could
be credited there. `tik actor add` says so when it registers the store's
first actor.
`tik new --published-only`, and every mint over MCP, raise the requirement
to `:published-by-another` for that call; nothing lowers it. A
`definitions.edn` that is not exactly this map refuses every mint until it
is fixed. The rule applies when a ticket is minted or re-pinned: tickets
that already pin an unpublished definition keep deriving as before, and
publishing that definition later covers them.

`tik show` answers before a mint whether a definition may be pinned:

```text
$ tik show support-request --actor agent
support-request  (v1)
  sha256-…
  published by: seb
  pin: agent may pin this definition
```

`--edn` and `--format json` print one record in place of the drawing:

| Key | Value |
| --- | --- |
| `process`, `version` | the definition's own id and version, empty when it has none |
| `hash` | the content address a ticket pins, empty when the definition has none |
| `source` | `name` for a definition of the store, `file` for a `.edn` file on this host |
| `archived` | whether the store holds the definition under this hash |
| `publishers` | the registered actors whose signature over it verifies |
| `actor` | the actor the verdict is for, the one `tik new` would act as |
| `pin` | `allowed`, and the `reason` and `message` of a refusal |

A definition that was found exits 0 whatever the verdict is, so a script
reads `pin.allowed`. A definition without a content address cannot be
pinned, and `pin` says why. With a ticket id the record is refused;
`tik status <id> --format json` describes a ticket.

The verdict covers the pin alone. A mint can still be refused because
`write-policy.edn` gates the actor, because the actor's key is missing or
unregistered, or under `signatures.edn`. `--published-only` is not
considered either. The verdict holds for the moment of the read: the
definition, its signatures or the policy can change before `tik new`, which
judges again, and a replica answers as of its last sync.

On a store on disk `tik new` archives the definition itself, so
`archived: no` alone is no obstacle there; such a definition still has no
publisher, which the store's policy may refuse. In direct server mode the server gives
the verdict, and it refuses a definition it has not archived. A file
argument is judged there as `tik new <file.edn>` would be. On disk
`tik new` takes no file, and the verdict is that of a ticket created once
the definition stands in `processes/` under its own id.

`tik show` itself writes nothing to the store; the built-in `track` is shown
without creating `processes/track.edn`. On a replica, as before any
command, a sync that is due runs first and submits the outbox.

## Verification

```sh
tik verify
tik verify --changed
tik root --witness
```

`verify` runs the ladder: content addressing, schema, signatures, and
re-derivation. `--changed` skips unchanged heads for a fast drift check
rather than the full audit. `root` prints one hash committing to the entire
store, optionally marked by a witness key as
`roots/<root>.cwitness.<fingerprint>` over
`{:witness/root … :witness/at …}`, optionally anchored to a third-party
timestamp.

A review verdict can also rest on a delegation the reviewer signed for a
whole batch (ADR 0068). The delegation is an attestation on the identity
registry that names each fact event by the SHA-512 of its stored bytes:

```clojure
{:claim :delegation
 :delegation/events #{"sha512-…" "sha512-…"}}
```

`verify` credits an event without a signature to its actor when a
delegation of that actor names it, and says which one. Only fact
assertions can be named. The delegation must be signed with a key
`actors` grants the reviewer, name 1 to 4096 events and carry no other
key.

A server or an import takes such an event only when its store already
holds the trusted delegation, so `tik sync` sends the identity registry
first. To import a bundle whose verdicts rest on a delegation, bring the
delegation into the store before it.

An older form of the delegation names a throwaway key that signed the
verdicts of one batch (ADR 0037):

```clojure
{:claim :delegation
 :delegation/public-key "ssh-ed25519 AAAA…"
 :delegation/not-after #inst "2026-11-23T20:04:00Z"
 :delegation/scope #{[#uuid "…" "sha256-…"]}
 :delegation/facts #{[:review :verdict]}}
```

`verify` credits a signature by that key to the reviewer only when the
delegation is signed with a key `actors` grants the reviewer, and the
verdict lies inside it. The verdict must name the reviewer as its actor,
be claimed no more than five minutes after the delegation, and sit on a
ticket and head pair the scope lists. It must also assert a fact path
the delegation allows.

For either form, a key granted through an identity binding or another
delegation cannot delegate. With `{:delegation {:require-touch true}}` in `oidc.edn`, the delegation must
also carry a touched security key's SSHSIG over its bytes beside the
composite signature; the touch adds user presence and never counts on
its own. `tik review --batch` makes it with the `sk-` key in
`--touch-key` or `TIK_TOUCH_KEY`, which `actors` registers for the
reviewer, before it stores anything. The `:delegation` map holds exactly
`:require-touch` with `true` or `false`; any other key, a missing one or
another value makes the setting malformed, and a malformed setting
credits no delegation at all. A delegation that credits nothing is
named in the output with the reason.

An event can also carry a post-quantum signature, an ML-DSA-65 sidecar
`<id>.pqsig.<fpr>` beside its SSHSIG one. `verify` checks every such
sidecar against `pq-signers` in the store root, which holds one line per
key:

```text
seb namespaces="tik-*" ml-dsa-65 MIIHsjALBglghkgBZQMEAxID…
```

The key is the base64 DER SubjectPublicKeyInfo, and `<fpr>` is the hex
SHA-256 of that DER. `namespaces` takes comma-separated patterns where
`*` is the only wildcard and every other character, brackets included,
stands for itself. A sidecar that does not verify, names a key
`pq-signers` lacks, or a key registered for another actor fails the
audit, and so does a malformed line. A store without the file is
checked as before.

To sign with ML-DSA-65, make a key with OpenSSL 3.5 or later, register
its public half, and point `TIK_PQ_KEY` at the private key:

```sh
openssl genpkey -algorithm ML-DSA-65 -out ~/.config/tik/id_ml_dsa_65.pem
echo "seb namespaces=\"tik-*\" ml-dsa-65 $(openssl pkey -in ~/.config/tik/id_ml_dsa_65.pem -pubout -outform DER | base64 -w0)" >> pq-signers
export TIK_PQ_KEY=~/.config/tik/id_ml_dsa_65.pem
```

Every write then carries both signatures. A write whose `TIK_PQ_KEY`
`pq-signers` does not grant the actor is refused before anything is
stored. `tik sign <id>` with `TIK_PQ_KEY` adds the sidecar to your own
events that lack one, which is how events written earlier gain it.

### Requiring post-quantum signatures

`signatures.edn` in the store root makes the second signature a
requirement from a chosen instant on:

```clojure
{:require #{:ssh-ed25519 :ml-dsa-65} :from #inst "2026-12-01T00:00:00Z"}
```

`:from` is written with seconds, at most three fraction digits, and `Z`
or a UTC offset in hours and minutes, such as
`#inst "2026-12-01T00:00:00+01:00"`. `verify`, `rederive` and the
bundle's `verify.sh` read only that spelling, so they always name the
same instant; lower case, a leap second, `24:00` and an instant before
1970 make the file malformed.

An event claimed at or after `:from` must carry a verifying signature by
its own actor for every algorithm in `:require`. An event claimed before
it needs the classical signature only, and must be anchored: it or a
later event in its ticket carries an ML-DSA-65 witness countersignature,
which seals the whole ancestry. Once Ed25519 can be forged, anyone can
write a new event with an old instant; the anchor tells that event apart
from the history that existed when the policy took effect. `:require`
always keeps `:ssh-ed25519`, so the scheme stays hybrid, and a file that
does not read as exactly this shape fails `verify` rather than counting
as no policy.

Switch it on in this order, with a key `pq-signers` allows to witness
(the `tik-*` pattern covers both `tik-event` and `tik-witness`):

```sh
echo '{:require #{:ssh-ed25519 :ml-dsa-65} :from #inst "2026-12-01T00:00:00Z"}' > signatures.edn
TIK_PQ_KEY=~/.config/tik/id_ml_dsa_65.pem tik anchor
tik verify
```

`tik anchor` writes `<head>.pqwitness.<fpr>` on every head of every
ticket. Anchor again whenever events claimed before `:from` were written
after the last anchor; `verify` names each event no anchor covers. Under
the policy, a write without `TIK_KEY` or, from `:from` on, without
`TIK_PQ_KEY` is refused before anything is stored. `tik review --batch`
is refused as well, because the facts it records carry no signature of
their own; review without `--batch` under such a policy.

### The migration anchor

```sh
tik migrate composite --dry-run
TIK_KEY=~/.config/tik/witness tik migrate composite
tik verify --expect-anchor <sha256>
```

A store whose history was signed with Ed25519 moves to composite
signatures through one signed file, the migration anchor
`anchors/<instant>.edn`. `migrate composite` is the only command that
still reads the SSHSIG signature of an event. It judges every event that
no composite signature by its own actor covers against `actors` as it
stands, and records one verdict per event: `:verified` with the actor and
the key's fingerprint (`SHA256:…`) when an SSHSIG signature verifies as
the event's actor, `:unsigned` when the event carries none, and `:failed`
when none of its signatures verifies. The anchor also records its
instant and the SHA-256 of the `actors` file it judged against.

Before it writes anything, the command lists every ticket whose reached
stages change once only covered events count: an event a composite
signature by its own actor covers, or one the anchor lists `:verified`
for the actor the event names. A ticket whose create event is neither
reaches nothing. `--dry-run` prints that list and stops; `--edn` prints
it as data. Without `--dry-run` the anchor is signed with the key
`TIK_KEY` names, which must be a witness key: `actors` grants it
`tik-anchor` and nothing beyond `tik-anchor` and `tik-witness`.

```text
witness namespaces="tik-anchor,tik-witness" mldsa87-p384 <base64>
```

Any other key is refused before anything is judged. The signature is the
sidecar `anchors/<instant>.csig.<fingerprint>`, and the command prints
the anchor's digest, the hex SHA-256 of its bytes. Record that digest
outside the store, on the migration ticket and in each reader's
configuration. `tik verify --expect-anchor <digest>`, or `:anchor` in the
store's entry of `~/.config/tik/stores.edn`, pins it:

```clojure
{:stores {:metio {:root "~/git/github.com/metio/.tik" :org "metio" :actor "seb"
                  :anchor "<64 hex>"}}}
```

With a pin, `verify` fails unless the store holds an anchor of that
digest whose witness signatures all verify, and names every other anchor
as crediting nothing. Without one, it checks every anchor and names each
as unpinned. Derivation follows the same pin: with `:anchor` in
`stores.edn`, only that anchor credits events in `tik status`, `tik
explain` and every other lens, and without one every anchor whose
witness signatures verify does. `tik verify <id>` notes each event of the
ticket that derivation does not credit, with the reason. The command refuses a replica, because the anchor is a
store file and a replica's files never reach the server it mirrors; run
it where the store lives on disk.

Once the anchor is pinned, the `ssh-ed25519` lines of `actors` can go.
`verify` and admission do not read a classical `.sig.` or `.witness.`
sidecar whose event the anchor lists `:verified` under the key the
sidecar names, and `verify` prints `credited by the migration anchor …,
not read`; such a `.witness.` witnesses nobody. A `.sig.` whose key
neither `actors` nor an identity binding names, live or expired, is
`not judged` beside a composite signature that verifies. Every other
classical sidecar fails as before, and a server never accepts one it
cannot verify from a connection. Definitions published with an
`ssh-ed25519` key alone still need its line: publish them again with a
composite key first.

## Moving tickets to newer rules

```sh
tik reprocess 3184 processes/support-request.edn
tik reprocess 3184 processes/support-request.edn --apply
tik reprocess 3184 sha256-b105287f… --apply
```

A ticket is judged by the rules it was minted under, so a definition that
grows leaves existing tickets deriving under the old one until you move
them — deliberately, because an implicit upgrade would re-judge a whole
store on an edit. The dry run prints the pinned-versus-proposed hashes,
which stages would be gained or would regress, and the new blockers.
`--apply` records the re-pin as a signed event, so the log keeps which
rules judged the ticket when.

The target is a file or the hash of a definition the store has archived
in `processes/by-hash/`. A client in direct server mode names it by hash,
since a file on that host is a definition the server never received:
publish it first with `tik process sign <file.edn>`, then name the hash it
prints. The path matters: in direct mode a bare name signs the definition
the server already serves under that name, not the edited file.
The dry run and the re-pin run on the client over the ticket the server
serves, and the server's admission gate judges the re-pin it submits.

## Storage

```sh
tik init --sqlite
tik store migrate --to file
tik export ./audit-copy
tik pack
tik gc --apply
```

The file store is the signed interchange format; SQLite keeps the same
events in one file. Migration is lossless in both directions — events,
their detached signatures and the attached blobs travel together. A file
store keeps a ticket's blobs in `tickets/<id>/blobs/`; a SQLite store keeps
them in `blobs/<id>/` beside `tik.db`. `export` materializes any store
as the file format. `pack` consolidates settled tickets into one
content-addressed pack each, and `gc` removes archived definitions no
ticket pins any more and no named definition is at, together with their
publication signatures.

A SQLite store numbers its changes: triggers in `tik.db` give a ticket
the next number of the store whenever one of its events or signatures is
added or removed, in the table `ticket_heads_v1`, and a server asks for
the tickets numbered since its last look instead of reading every
ticket. The table is an index over the events and holds nothing of its
own. A store written by an earlier release needs no step of yours: the
first command or server that opens it adds the table and fills it, and
does so again if the table or one of its triggers is ever dropped.

A command writes to a `tik.db` only where one exists. `tik init
--sqlite` and `tik store migrate --to sqlite` are the commands that
create one, so no empty database appears where one was moved away. Stop
every server and command of the store before you move `tik.db`: without
it they take the directory for a file store, which shows no tickets and
accepts new ones.

## Handing a ticket to someone else

```sh
tik bundle 3184 --out evidence.tgz
tik import evidence.tgz
tik rederive evidence.tgz
```

`bundle` packs one ticket as an [evidence bundle](/evidence/): the events,
their signatures, the pinned definition and the registry, checkable with
coreutils. `import` brings someone else's events into this store, merging
by content address so importing twice is a no-op. An import is a write:
every event it adds must carry a composite signature by its own actor
that this store's `actors` grants `tik-event`, and every composite
signature beside it must verify, or nothing is imported. The `actors` file
a bundle carries is not consulted. Every event and sidecar then
passes the first three checks of [admission](#admission) before it is
stored; what they refuse is named, stays out, and makes the command exit 3.
A blob whose bytes do not hash to its name stops the import before anything
is written. In a replica, the imported events, signatures and blobs wait in
the outbox until the next push submits them. `rederive` recomputes
what a bundle's facts imply without importing anything.

## Admission

```sh
tik admit outbox/ --as bot
tik import --verify evidence.tgz
```

`admit` judges a batch of events and sidecars the way a server judges what
a client submits, and writes nothing. Each event is refused at the first
check it fails: its bytes must be canonical and hash to its id, every
parent must be in the store, a composite signature by its actor that
`actors` grants `tik-event` must verify, as must every signature
`signatures.edn` requires, its actor must be the one `--as` names, and
`write-policy.edn` must admit it. A refused event refuses its descendants.
A sidecar is admitted only when it verifies over its event's bytes for a
key of that event's actor and no other bytes are stored under its name.
Every refusal is printed with its step and reason, and the command exits 3
when there is one; `--edn` prints every verdict.

`import --verify` runs the same checks on a bundle or another store's
directory and stores only what they admit.

The first three checks, bytes, parents and signatures, judge an event and
its sidecars alone, so every replica of a store runs them the same way on
what it pulls. Every path that adds an event to a store runs them as well:
a local write, which a server's pipelines and bridges write through, a
plain `import`, the git export's intake and a replica's pull. A write they
refuse stores nothing and names the step, such as a second
`:ticket/create` of a ticket (`:parents/second-root`). A store therefore
never holds an event a replica of it refuses. The one exception is a local write's
own composite signature by a key `actors` does not register: the write is
stored, `tik verify` fails its signature, and a replica refuses that
signature until the writer's key is registered with `tik actor add`. A store written by an older
release may still hold such events: `tik verify` names each one under
"admission", and `tik-server` logs them under `[<store>/admission]` when it
starts.

## Quarantine

```sh
tik verify 12501c51
tik quarantine 12501c51
tik quarantine 12501c51 281c5fca --reason "a second root the Mac mini's bridge minted" --apply
```

`quarantine` repairs a ticket the store holds and a replica refuses. It
moves the events it is given, every event of the ticket that descends from
one of them and their signatures out of the store's event set into the
store's quarantine, where they are kept byte for byte: `quarantine/<id>/`
beside `tickets/` in a file store, the `quarantine` tables in a SQLite
store. Nothing is deleted. Without event ids it takes the events a replica
refuses; of two roots that is the later in `(at, id)` order. A replica keeps
the root it saw first, so when replicas hold the later root, name the other
one. Without `--apply` it prints what would move and changes nothing.

With `--apply` it first records the move as a signed attestation on the
ticket, `{:claim :quarantine :events [...] :reason "..."}` by the actor
who ran it, so who quarantined which events, when and why reaches every
replica. It refuses unless that actor is a member of the `:maintainer`
role (see [Roles](#roles)) and signs with a key the role register pins for
them, where the store has a register, `--reason` says why in at
least ten characters, and the ticket afterwards keeps a `:ticket/create`
and holds nothing a replica refuses. It runs on the store itself, never on
a replica; for a store a server holds, run it with `TIK_ROOT` naming the
store's directory on the server. From then on the admission gate refuses
every quarantined event and its descendants (`:parents/quarantined`), so
no import, git export or submit brings them back, and replicas that
isolated the ticket pull it again.

```sh
tik prepare set 3184 outcome=shipped --actor bot --format json
printf %s "$EVENT_BASE64" | base64 -d > event
tik submit 3184 "$EVENT_BASE64" "$(tik key sign event --key ~/.config/tik/bot.key)" --as bot
```

`prepare` prints the bytes of the event `tik agent set` or
`tik agent attest` would append for an actor, refused unless the frontier
admits it, and writes nothing. The actor signs them with its composite
key, `tik key sign <file>`, which prints the signature in base64, and
`submit` stores the event and its signature once the same checks admit
them. The signature is named by the key of the event's actor in `actors`
that made it, so a submit signed by any other key is refused before the
checks run.

`write-policy.edn` decides who may append at all. Without it every actor
may append any event it signed, as on a local store:

```clojure
{:default :gated
 :actors {"seb"    :open
          "github" {:writes [[:fact/assert [:pr]]]}
          "bot"    {:writes [[:ticket/create]]}}}
```

An open actor may append anything it signed. A gated actor may append a
fact or an attestation only when the frontier admits it for that actor,
exactly as `tik agent set` does. An actor with `:writes` may append what
its patterns match, `[type]` or `[fact-type path-prefix]`, and is gated
for everything else. An actor the policy does not name gets `:default`.

## Remote stores

```sh
tik-server serve --port 7777 --mcp-origin http://127.0.0.1:7777
tik clone http://127.0.0.1:7777 ./replica
cd replica && tik set 3184 outcome=shipped
tik sync
tik outbox
tik remote trust --accept
```

A server with an origin answers the sync API below `/v1/`, or below
`/s/<store>/v1/` for a store of a multi-store backend whose `:mcp-origin`
is set. Every request carries a connection assertion signed by an actor of
that store with its composite key (`tik mcp-auth`), so the CLI needs
`TIK_ACTOR` and `TIK_KEY` for a replica, and the store's `actors` must
grant that key `tik-event`. The replica names the server's origin in its assertions;
it is the store's URL unless `remote.edn` sets `:origin`, so a server is
configured with that URL as its origin.

The server reads at most 64 KiB of a request body before it has checked
the request's credentials, which it reads from the headers. Once a
connection assertion or the `/mcp` bearer token holds, a body below
`/v1/` may be as large as the sync API's 64 MiB, and one on `/mcp` as
large as an MCP message. A request without them is answered `401`
unread, a declared `Content-Length` past what the request may send
answers `413` before any of the body is read, and a chunked body answers
`413` once it passes the limit. A request head may be 16 KiB (`431`
above), a connection that sends or takes nothing for 30 s is closed, a
body slower than 1 KiB/s once 10 s have passed answers `408`, and the
number of connections is not capped. Under babashka the server runs on
the http-kit babashka ships instead, which reads up to 8 MiB of every
body before any check and has none of these timeouts (ADR 0056).

`clone` shows the store's trust inputs (`actors`, `pq-signers`,
`signatures.edn`, `definitions.edn`, `oidc.edn`, `role-register`, `roles.edn` and the
issuer keys under `jwks/`) with the digests of their bytes. It pins them in the
replica's `remote.edn` once you accept them, or at once with
`--accept-trust`, and then pulls every ticket. Each pulled event must have
canonical bytes that hash to its id, parents the replica holds and the
signatures `signatures.edn` requires, verified against the pinned inputs.
A pulled event needs no composite signature, since a server may hold
events written before every write carried one; every write the replica
submits carries one, and the server refuses a write without it.
The named and archived process definitions, and the signatures that
publish them, come along. A pull whose trust inputs differ from the pins
stops and names both digests until `tik remote trust --accept` pins the
served ones. The replica then holds exactly the served trust inputs: the
accept writes the changed ones and removes those the server no longer
serves, and a pull removes any trust input the replica holds without a
pin. The replica hashes every served input itself and refuses one whose
stated digest is not that of its bytes; it never writes an input whose
bytes do not hash to the digest it is pinned under. A pull is refused as
a rollback when the server no longer holds an event the replica pulled
from it.

A ticket of which the server serves an event or sidecar the replica does
not admit is isolated, and the pull goes on with every other ticket and
advances its cursor. The replica keeps what passed of that ticket, prints
a warning naming the ticket and the refusal on every pull, keeps it under
`:isolated` in `.tik-remote-state.edn`, and asks the server for the ticket
again on every pull until it passes, which it does once the server's
maintainer has repaired the ticket with `tik quarantine`.

In a replica, every command reads and derives from the replica's own
events. Before a command runs, the replica pulls when its last pull is
older than `:freshness` (two seconds). It always pulls before
`agent`, `probe`, `review`, `sign` and `verify`, which refuse to run when
the pull fails. A write is signed, stored in the replica and named in
`.tik-outbox/`, and the command submits it once it returns. The server
judges it by the checks of `tik admit` for the actor the assertion proved.
An event it refuses leaves the replica for `.tik-refused/`, and its
reason is stored beside it. `outbox` lists what is still pending and what
was refused, and `sync` submits and pulls at once. A replica that cannot
reach its server keeps working from what it holds, and `TIK_OFFLINE=1`
keeps every command off the network. Two replicas that wrote while apart
hold the same events once both have synced, because the store only grows
and every event is named by its content.

`TIK_ROOT` may name the store's URL instead of a directory. The CLI then
keeps the replica in `$XDG_STATE_HOME/tik/remotes/<host>_<port>/<store>-<digest>/`,
the digest taken over the whole URL, so URLs that differ in scheme or
in a path prefix before `/s/` keep separate replicas. It clones the
replica on first use, pinning whatever trust inputs the server serves
at that moment, and refuses a replica directory whose `remote.edn`
names another URL. An entry of the host's store registry with `:url`
opens the same replica by name, `tik --store <name> …` or `TIK_STORE`,
and signs as the entry's actor with its key. `tik remote blob <id> <hash>` fetches one blob into
the replica; blobs a replica attaches are uploaded with its next
submission.

The server limits what each client may ask of it, before the work a
request would cost. Each source address pays one token per request,
before the request is routed or its assertion verified. Each actor of a
store pays one token per request once its assertion verified, and one
per byte of every request body before the body is read as a message. A
submit carries at most `:submit/events` events and as many sidecars, and
the store's blobs together at most `:store/blob-bytes`. A request the
bucket cannot pay for now is answered 429 with `Retry-After` in seconds;
a body larger than the actor's whole byte burst, a submit with too many
entries and a blob over the quota are answered 413. The message names
the limit (`limit/address-requests`, `limit/actor-requests`,
`limit/actor-bytes`, `limit/submit-events`, `limit/blob-quota`,
`limit/probe-waiting`), and the
server logs every refusal with the limit, the address, actor or store, and
how often that limit refused so far.

| Limit | Default |
| --- | --- |
| `:address/requests` | 600 a minute, 120 at once |
| `:actor/requests` | 600 a minute, 120 at once |
| `:actor/bytes` | 64 MiB a minute, 128 MiB at once |
| `:submit/events` | 2000 |
| `:store/blob-bytes` | 1 GiB |
| `:probe/waiting` | 20 tickets an actor waits for with `tik probe --server` |

The CLI submits at most 1500 events and sidecars at once, so a store
whose `:submit/events` is lower refuses a large push from a replica.
An IPv6 source is counted by its /64. Behind a reverse proxy every
request comes from the proxy, so a multi-store backend names the proxy
in `:serve :trusted-proxies`, and the rightmost address of
`X-Forwarded-For` that is not a trusted proxy is the source; from any
other peer the header is ignored. The buckets live in the server's
memory, at most 65536 per table with the least recently used dropped
first, and a restart refills them.

## Alerts out, mail in

```sh
tik effects run --config effects.edn --dry-run
tik bridge email < message.eml
```

`effects run` pushes derived stage transitions to Slack, Discord, Matrix,
Teams, ntfy, PagerDuty, plain webhooks, email, or any program through the
command sink. Any sink field may be a secret resolved at send time — from
an environment variable, a file, a command, or a systemd credential — so
no secret sits in the config file.

The email bridge turns messages into tickets and comments, and replies
carrying `tik> key=value` lines become facts, which closes the loop for
people who never leave their inbox.

## The gated agent surface

```sh
tik agent actions 3184 --actor bot
tik agent set 3184 severity=:high --actor bot
```

An agent sees only what the frontier admits for its role, and anything else
is refused with the derived reason. The boundary is the same derivation
everyone else reads, so it cannot be talked around.
