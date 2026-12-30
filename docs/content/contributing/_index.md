---
title: Contributing
description: The toolchain, the gate a change passes, and where new code belongs.
---

```sh
git clone https://github.com/metio/tik.git
cd tik
eval "$(breto env)"
```

[breto](https://github.com/metio/breto) installs the toolchain `.breto.edn`
names — GraalVM, Clojure, babashka, clj-kondo, TLC, Hugo and the lint tools —
in the versions the [metio/toolchains](https://github.com/metio/toolchains)
groups pin, so local and CI resolve identical versions. Every command below
assumes that environment.

## The gate

Two commands hold the gate, split by how long a check runs:

```sh
breto run ci-local   # before every push
breto run ci-full    # ci-local and the long-running checks
```

`ci-local` runs clj-kondo, the shared lints, the process tests, the format
check and every test that carries no `:ci-full` marker. Its budget is 15
minutes in a build slot of a loaded macOS host and 5 minutes on a Linux
development host. `ci-full` adds eastwood and splint, the TLA+ and Lean
checks, the marked tests and the controls of the native smoke test. Each
part is a command of its own (`breto run ci-tla`, `breto run ci-slow-tests`,
…), so a change runs the part it touches. Run all of `ci-full` on a Linux
host with OpenSSL 3.5 and `sqlite3`; CI's Verify workflow runs the
same checks in jobs of its own, and the test `tik.ci-tasks-test` fails
when the two differ. The TLA+, Lean, process test and native smoke jobs run
in the merge queue only, so a green pull request has not passed them.

**The marker.** A namespace or a single test leaves `ci-local` with a
reason:

```clojure
(ns ^{:ci-full "takes 10 s or more on a Linux development host"} tik.rederive-test …)
(deftest ^{:ci-full "flock(1) is util-linux; macOS has none"} the-lock-excludes …)
```

Mark a namespace that takes 10 seconds or more in a build slot. Where at
most three tests hold most of that time, mark those tests. Mark a test that
fails on a supported development host on unmodified main with its cause; the
change that repairs the cause removes the marker. A test without a marker
runs in `ci-local`, so a new namespace is never left out by default.

**Lean** is a breto project of its own, `formal/lean`, because it is about
3 GB unpacked. `breto run ci-lean` installs it on its first run, a download
of 904 MB on macOS, and `bb lean <mode>` runs a single mode of
`formal/lean/check.sh`, such as `bb lean build` or `bb lean controls`. Two
conditions hold for the account that installs it:

- On macOS, the metio/packages registry is release 2026.12.29191831 or
  later. `breto update registry-metio-packages` installs the latest one.
- With a breto older than 2026.12.26203746, the umask is not stricter than
  022. Run `umask 022` first where the shell sets a stricter one.

**Only CI runs** these jobs of the Verify workflow:

| Job | Reason |
|---|---|
| `evidence` | installs the released tik and reads release files from GitHub |
| `native-builds` | builds per platform on runners of that platform |
| `image` | needs a container engine |
| `changes`, `verify` | choose and collect the other jobs |
| vulnerabilities (in `clojure`) | needs a GitHub token and the advisory service |
| Baseline workflow | REUSE and the secret scan, shared with every repository |

The single checks:

```sh
bb test        # JVM test suite (kaocha + test.check)
bb lint        # clj-kondo: 0 errors, 0 warnings
bb analyze     # eastwood + splint
bb fmt         # cljfmt (bb fmt fix rewrites)
bb tla         # TLC model checks
bb tik test processes/support-request.tests.edn
reuse lint     # every file carries SPDX headers (0BSD)
```

All of it is green on main and expected to stay that way. `bb tla` asserts
that `ChaoticFixpoint` **fails** — a passing chaotic model means a
documented counterexample was lost.

Focus a single namespace or var while iterating:

```sh
clojure -M:test --focus tik.stage-test
clojure -M:test --focus tik.stage-test/sticky-milestone-survives-retraction
```

## Where code belongs

- **Kernel** (`src/tik/*.cljc`) — deterministic, pure, replayable forever.
  No I/O of any kind: no HTTP, no SQL, no environment variables, no
  implicit clock. Time enters as the explicit `now` argument. Everything
  external arrives as a signed event.
- **Store** (`src/tik/store/`) — the one I/O seam, behind the EventStore
  protocol.
- **Porcelain** (`cli/`) — may format, cache, and do I/O, and may evolve
  quickly, as long as nothing it caches is treated as authoritative.

Dependencies point one way: porcelain depends on the kernel, never the
reverse. The kernel speaks EDN; English prose belongs in lenses.

## Six test layers

Each has caught a real bug the others missed, so a change to kernel
semantics extends the layer that would have caught its bug:

1. **Golden byte tests** pin the canonical serialization. A change to
   `canonical.cljc` invalidates every event id and signature ever written.
2. **The conformance corpus** (`corpus/`) — event files plus expected
   derivations. The corpus, not the Clojure, is the definition of tik.
3. **Property tests against a reference kernel** — a deliberately slow
   prefix-replay implementation the optimized fold must agree with, with
   generators biased toward timestamp ties.
4. **TLA+ models** (`spec/`) for merge convergence and fixpoint semantics.
5. **A Lean 4 model** (`formal/lean/`) with machine-checked proofs of order
   independence, the unique stratified fixpoint and monotonicity, run beside
   the kernel as a differential oracle (`bb lean`, see
   [Machine-checked proofs](/concepts/proofs/)).
6. **Fuzzing** — the other layers feed valid input and check the answers;
   this one feeds garbage and checks the *manner* of failure. The contract
   is to fail well: structured rejection, never a raw exception, never a
   silent pass.

## Why things are the way they are

The [decision log](/decisions/) records every load-bearing choice with the
context that forced it and the consequences that follow. Several entries exist
to name something tik will not do, so it is the fastest way to find out whether
an idea has already been settled.

## Smells

A change carrying any of these is probably changing the model rather than
extending it, and wants a design discussion first: caching a derived value
as authoritative, a new event type or guard keyword, ordering derived from
parents, a guard that queries anything, a leader or lock or quorum on a
correctness path, a self-minted event with a non-deterministic field, or
kernel code doing I/O.

## Regenerating the process gallery

The pages under [/processes/](/processes/) are generated from `processes/` and
`templates/`, not written by hand:

```sh
tik gallery processes templates \
  --out docs/content/processes \
  --assets docs/static/processes \
  --intro docs/processes-intro.md
```

One command writes all three parts, because they have to agree. `--out` is
the pages a person reads. `--assets` publishes what those pages cite — each
definition's archived bytes, its publication signature, and the `actors` file
that signature checks against — so a page naming an address and the file at
that address ship together. `--intro` splices in the library-specific prose,
kept in a file precisely so regenerating cannot discard it.

Each page carries the content address it was generated from, so a page that
has fallen behind names a hash nothing here publishes. Regenerate after
changing a definition.

## Licensing

Every file carries `SPDX-FileCopyrightText` and `SPDX-License-Identifier`
(0BSD), inline where the format allows comments and through `REUSE.toml`
where it does not.
