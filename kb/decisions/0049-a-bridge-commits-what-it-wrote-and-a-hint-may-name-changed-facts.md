---
type: decision
status: accepted
date: 2026-12-04
title: A polling bridge commits exactly the files it wrote to a git-backed store, and a hint may name the facts a subscriber asked about
supersedes: null
---

# ADR 0049: A bridge commits what it wrote, and a hint may name changed facts

## Decision

Proposed on 2026-12-03 and accepted on 2026-12-04, once its
implementation had merged as 07f9888 under ticket 80097d00 of the metio
store and the maintainer had approved that ticket's review. The commit
lives in `tik.commit-plan` and `tik.bridge-commit`, wired in
`tik.bridge-sync`; the hints are changes to `tik.notify` and
`tik.notifier`. It closes two gaps that kept agents polling GitHub after ADR 0045:
the facts a bridge writes reached other clones of a git-backed store only
when somebody committed them by hand, and a waiter on a fact that moves no
stage (a pull request leaving the merge queue) was never woken. Each
choice names the alternatives, ranked by security first, then
extensibility and re-use, then performance. Both pieces stay where ADR
0048 puts them: the commit with the bridges in the CLI module, the hints
in the notifier, a server module.

### Bridge commits

**A polling bridge whose config has a `:git` block commits, at the end of
its sweep, exactly the files it wrote, under the store's flock, and with
`:push true` rebases onto the remote branch and pushes.**

1. **Only what it wrote.** The sweep's store is wrapped in a recording
   store that passes every call on and notes each event, sidecar and
   pinned definition it writes. Those paths are the only candidates, and
   every candidate must match the exact shape of such a file
   (`tickets/<id>/events/sha256-<hex>.edn`, a `.sig.`/`.pqsig.`/
   `.witness.`/`.pqwitness.` sidecar of one, `processes/by-hash/
   sha256-<hex>.edn`). They are staged by name and committed with
   `git commit --only --signoff`, so an untracked file another agent left is never
   staged and a change somebody else staged stays staged and out of the
   commit. Declined: `git add -A tickets/`, or committing what `git
   status` shows. Both would commit an agent's half-done work under the
   bridge's name, and a bridge is an actor whose writes must stay its own.
2. **The store's lock, as flock(2).** The steps run while a child
   `flock --exclusive --timeout N <git-dir>/<lock> sh -c 'echo locked &&
   exec sleep …'` holds the lock, the same lock the store's scripts take with `flock`,
   so a bridge never commits, fetches or rebases inside an agent's commit.
   Declined: a JVM `FileChannel.lock`, which on Linux is an fcntl lock
   that flock(2) does not see, so it would exclude nothing. The holder's
   death, or ours, releases the lock.
   Amended on 2026-12-11 under ticket b4308894 of the metio store: a host
   without the `flock` program, macOS among them, takes the lock as a
   `FileChannel` lock on the same file, held by the bridge's own process,
   instead of failing every commit. On macOS that lock and flock(2)
   exclude each other (checked with Perl's `flock` against an fcntl lock
   on macOS 27.2.1), so the store's scripts are still waited for; on Linux
   they do not, so `flock` stays the lock wherever it is installed. Threads
   of one process take turns before taking the file lock, which the JVM
   grants a process only once.
   Amended on 2026-12-22 under ticket 0380cf64 of the metio store: the
   holder runs `sh -c 'echo locked; while kill -0 "$1"; do sleep 1; done'`
   with the bridge's own pid as `$1`, and ends within about two seconds
   of the bridge ending. The death of the bridge did not end `sleep`,
   which outlived a SIGKILL, OOM kill or halt for up to a day and kept
   every later commit waiting for the lock. The bridge's pid is passed
   because `$PPID` of the holder is `flock`, which outlives the bridge.
3. **Nothing is lost, nothing blocks.** A lock not free in time, or a
   branch other than `:branch`, defers the commit; the paths go to a
   pending list beside the bridge cursors, outside the store, and the
   next sweep commits them. Paths read back from that list are checked
   against the same shapes, so a tampered list names nothing else, and
   paths whose file is gone are dropped. One commit names at most
   `:max-paths` files (2000 by default); the rest stay pending. A
   failed push leaves the commit on the branch; the next sweep pushes
   whenever the branch is ahead of the remote, also when it wrote
   nothing. A working tree with tracked changes that are not the bridge's
   defers the push instead of stashing somebody else's work. A failed
   commit or push counts as an error (exit 1, so a unit's `OnFailure`
   fires); a deferral does not.
4. **Opt-in, in the bridge config.** Without `:git` nothing changes, so
   a store without git, without a remote, or kept in SQLite works as
   before; a SQLite store refuses the block. `:remote`, `:branch` and
   `:lock` must be plain names, so the config cannot point a push at a
   URL or the lock outside the git directory. Declined: a store-wide
   `git.edn`. The bridge config already sits in the store root, is the
   file a bridge reads, and lets one store commit from one bridge and not
   another. Declined: committing from the backend after a pipeline. The
   backend would have to tell the bridge's files from everybody else's
   without the record the bridge itself keeps.
5. **One step for the API bridges.** `bridge github`, `gitlab`,
   `redmine` and `odoo` share it through `tik.bridge-sync/bridge-store`.
   The GitHub webhook server commits nothing, so it records nothing. The
   mail bridges (`email`, `imap`, `pop3`, `pimdir`) do not read a `:git`
   block and commit nothing.

### Fact hints

**A subscriber may name fact paths (`tik notify watch --facts
merge.queue,merge.commit`, `"facts": [...]` in the subscribe request,
`:facts` on a configured sink). It then also receives a hint when one of
those facts changes without a stage change, and such a hint names the
changed paths among those it asked for in `"facts"`.**

1. **Names, never values.** ADR 0040 keeps fact values out of a hint, and
   this keeps it so. The notifier tracks a digest of each fact's status
   and value per ticket, in its cursor, and a diff names the paths whose
   digest moved: assertion, change, retraction, dispute or conflict.
   Declined: carrying the new values, for the reason ADR 0040 point 1
   gives.
2. **Verified only.** Fact changes ride on the same observation as stage
   changes: an observation that fails verification yields no diff and
   keeps the last verified digests, so an unsigned or forged event wakes
   nobody, and a later signed event on a ticket that still holds an
   unsigned one stays refused.
3. **Backwards compatible on the wire.** A subscriber that names no facts
   gets exactly the hints it got before, with the same six keys; a hint
   whose stages did not move never reaches it. A notifier that routes
   facts names them in its `subscribed` answer, and `tik notify watch
   --facts` refuses an answer without them, so a new client never waits
   silently on an old notifier. An old client never sends `facts`. A
   cursor entry written before facts were tracked records them on its
   next change and names none, so an upgrade does not announce every
   fact of every ticket.
4. **Bounded and inert.** A subscription names at most 32 paths of
   letters, digits and `_+?!-` joined by dots, at most 128 characters
   each; a hint only ever names such a path, so a fact name cannot forge
   a JSON line or reorder a terminal. A path covers the paths below it
   (`merge` covers `merge.queue`), never a prefix of a segment. Within a
   coalescing window, the changed paths are unioned.
5. **Declined: a separate hint kind.** A `"kind": "facts"` message would
   reach old clients as an unknown hint, and a stage change that also
   changed a named fact would arrive as two hints. One hint with an
   optional key keeps one message per ticket per window.

## Consequences

- A store with `:git {:push true}` in its bridge config needs the
  bridge's environment to reach the remote and to sign commits the way
  its git config asks; otherwise every commit or push fails and the
  sweep exits 1 until it can.
- An agent can wait on `tik notify watch --facts merge.queue` instead of
  asking GitHub whether a pull request left the merge queue, once a probe
  records that as a fact.
- A rebase can still fail when another clone pushed files that sit
  untracked in this working tree; the push then fails, is reported, and is
  retried each sweep until somebody commits or removes those files.
- A fact flipped and flipped back inside one coalescing window is still
  named as changed. Receivers re-derive, so the cost is one look.
