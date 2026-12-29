---
type: runbook
title: tik-dev / :landed
---

# Runbook: tik-dev / :landed

Assert `gate=:green` only after `breto run ci-local` is green locally
and the merge-queue run of CI's Verify workflow is green for the commit.
A pull request's own Verify run skips tla, lean, the process tests and the
native smoke controls, so its green result is not enough. Not the one
check your change touched — all of them.
Sticky: a later gate dispute does not un-land; file a new bug ticket
instead. If the gate is red, assert `gate=:red` honestly and fix
forward.
