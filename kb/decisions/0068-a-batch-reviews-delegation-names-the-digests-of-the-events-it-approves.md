---
type: decision
status: accepted
date: 2026-12-29
title: A batch review's delegation names the SHA-512 digests of the verdict events it approves
supersedes: null
---

# ADR 0068: A batch review's delegation names the digests of the events it approves

## Decision

Accepted by the maintainer's approval of the plan this decision was built
from. It replaces points 1 to 3 of ADR 0037 for every new batch, and
amends points 3, 6 and 10 of ADR 0055 and its import rule.

**`tik review --batch` signs one delegation that names each verdict event
by the SHA-512 of its stored bytes. No throwaway key exists, and the
verdict events carry no signature of their own.**

1. **The manifest form.** The body of a `:delegation` attestation on the
   identity registry is

   ```clojure
   {:claim :delegation
    :delegation/events #{"sha512-<128 hex>" …}}
   ```

   with 1 to 4096 digests and no other key. A body that carries
   `:delegation/events` beside anything else is malformed and covers
   nothing. The key form of ADR 0037 stays readable and creditable as it
   was, and tik writes it no more.
2. **What a manifest covers.** An event counts as its actor's when the
   delegation is trusted, the event is a `:fact/assert`, its
   `:event/actor` is the delegator, and the SHA-512 of its stored bytes is
   listed. Trust is judged as before: a signature by the delegator through
   `actors` alone, and the touch where `oidc.edn` requires one. There is
   no window and no scope, because the digest fixes the ticket, the
   parents, the path, the value and the claimed instant.
3. **The delegation is stored first.** The reviewer's tool builds every
   event, signs and stores the delegation, then stores the events. A stop
   in between leaves digests that name no stored event, which credit
   nothing, and the next review lists what still waits.
4. **A store admits a named event only once it holds the delegation.**
   Step 3 of the admission gate and `tik import` accept an event without a
   composite signature when a trusted delegation *already stored there*
   names it. A delegation in the same batch, or in a bundle's `identity/`,
   is not consulted. A replica's push therefore submits the identity
   registry before any other ticket.
5. **Bundles are format version 3.** A bundle carries the delegations that
   name its events. `tik rederive` and `verify.sh` credit the events by
   digest, and fail a bundle in which an event rests on a delegation that
   is not trusted.
6. **Direct mode refuses `tik review --batch`.** Serving it there takes
   two ordered submits and the store's trust inputs on the client, which
   is work of its own.

## Context

ADR 0037 let one touch approve a list by delegating to a key that lives
for seconds. The signature covered the heads and the fact paths, and the
values were signed by the throwaway key. Whoever obtained that key could
sign other values on the listed heads, backdated into the window.

An event's bytes are known before they are signed, so the one signature
can name them. The touch then covers the exact values, and there is no
key to protect, no window to bound and no clock to believe.

The digest is SHA-512 although the event id is a SHA-256 content address.
The composite signature of ADR 0055 signs a SHA-512 pre-hash, and naming
events by a shorter hash would make their credit weaker than that of an
event the reviewer signed directly.

## Consequences

- A batch verdict is not signed alone. A store that lost the delegation
  credits its events nothing, and `tik verify` counts them as unsigned.
- A store whose `signatures.edn` requires a signature on every event
  takes no batch, since a named event carries none. The review is refused
  before anything is signed.
- Credit through a delegation rests on the identity registry, which no
  file of the store root stamps. A ticket with a fact no signature and no
  anchor credits is therefore derived afresh rather than served from the
  row cache, because a delegation that arrives later can change it.
- A reader of bundle version 2 would credit nothing to a named event, so
  the format's own rule asks for the new version. Versions 1 and 2 stay
  readable.
- A batch of more than 4096 facts is refused before anything is signed,
  which keeps the delegation near 560 KB.

## Alternatives considered

- **Naming events by their SHA-256 id.** Shorter, and already computed,
  but it would tie the credit of an event to a weaker hash than the
  composite signature uses.
- **Trusting a delegation from the same batch at admission.** One submit
  would be enough, but an event would be admitted on the strength of an
  entry the gate may still refuse.
- **Allowing both forms in one body.** A reader would have to decide which
  half counts, and two verifiers could decide differently.
