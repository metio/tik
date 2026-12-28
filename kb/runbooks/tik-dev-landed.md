---
type: runbook
title: tik-dev / :landed
---

# Runbook: tik-dev / :landed

Assert `gate=:green` only after `breto run ci-local` is green locally
and CI's Verify workflow is green for the commit. Together they cover
kaocha, kondo (0/0), eastwood, splint, cljfmt, tla, lean, process tests,
reuse, typos and markdown. Not the one check your change touched — all
of them.
Sticky: a later gate dispute does not un-land; file a new bug ticket
instead. If the gate is red, assert `gate=:red` honestly and fix
forward.
