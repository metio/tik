#!/usr/bin/env python3
# SPDX-FileCopyrightText: The tik Authors
# SPDX-License-Identifier: 0BSD
"""Decide which jobs of the Verify workflow a pull request needs.

Each changed path takes the jobs of the first rule whose pattern it matches.
A path no rule names runs every job, so a new kind of file is tested until a
rule says otherwise. The workflow runs every job outside pull requests, and
every job when this script fails, so it never decides a merge-queue run.

    dev/ci_changes.py --base REV --head REV   # compare two revisions
    dev/ci_changes.py PATH...                 # explain the given paths

It prints one `job=true|false` line per job, appends them to $GITHUB_OUTPUT
when that is set, and writes the rule of every path to $GITHUB_STEP_SUMMARY
when that is set.
"""

from __future__ import annotations

import argparse
import fnmatch
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

JOBS = (
    "clojure",
    "tla",
    "lean",
    "process-tests",
    "evidence",
    "native-smoke",
    "native-builds",
    "image",
    "lint",
)

EVERY_JOB = frozenset(JOBS)

# Lint reads every file of the repository, so it runs on every pull request.
ALWAYS = frozenset({"lint"})

# The Clojure code and everything built from it. The Lean oracle runs the
# kernel with the test and dev paths of the :dev alias, the process tests and
# the evidence job run tik itself, and the native smoke controls run this
# checkout under babashka. TLA+ and the image read none of it.
CODE = frozenset({"clojure", "lean", "process-tests", "evidence", "native-smoke"})

# What the native binaries are built from and what their smoke reads: the
# arm64 builds compile them, and the smoke copies sample processes into its store.
BINARY = CODE | {"native-builds"}
SMOKE = frozenset({"native-smoke", "native-builds"})

# First match wins. `*` crosses directories, and a pattern without `/` matches
# top-level paths only.
RULES: tuple[tuple[str, frozenset[str]], ...] = (
    # The toolchain, the dependencies, the workflows and actions, and this
    # script decide what every job runs.
    (".github/*", EVERY_JOB),
    (".breto.edn", EVERY_JOB),
    ("breto.lock", EVERY_JOB),
    ("deps.edn", EVERY_JOB),
    ("bb.edn", EVERY_JOB),
    ("dev/ci_changes.py", EVERY_JOB),
    ("dev/ci_changes_test.py", EVERY_JOB),
    # Files one job alone reads.
    ("spec/*", frozenset({"tla"})),
    # The test suite compares the Lean version of these two.
    ("formal/lean/.breto.edn", frozenset({"clojure", "lean"})),
    ("formal/lean/lean-toolchain", frozenset({"clojure", "lean"})),
    ("formal/*", frozenset({"lean"})),
    ("Containerfile", frozenset({"image"})),
    (".dockerignore", frozenset({"image"})),
    ("container/*", frozenset({"image"})),
    ("dev/image-smoke.sh", frozenset({"image"})),
    ("dev/native-smoke.sh", SMOKE),
    ("dev/native-skill-smoke.sh", frozenset({"native-builds"})),
    ("dev/native-tls-smoke.sh", frozenset({"native-builds"})),
    ("dev/native-smoke-controls.sh", frozenset({"native-smoke"})),
    ("dev/native-smoke/*", SMOKE),
    # The test suite reads these pages: guide_test the getting-started guide,
    # docs_index_test the two indexes of the knowledge bundle.
    ("docs/getting-started.md", frozenset({"clojure"})),
    ("docs/content/runbooks/_index.md", frozenset({"clojure"})),
    ("docs/content/decisions/_index.md", frozenset({"clojure"})),
    # The rest of the website, which the Documentation workflow builds.
    ("docs/*", frozenset()),
    # Data the test suite reads, which tik itself does not ship.
    ("test/*", CODE),
    ("tests.edn", frozenset({"clojure"})),
    (".clj-kondo/*", frozenset({"clojure"})),
    (".cljfmt.edn", frozenset({"clojure"})),
    (".splint.edn", frozenset({"clojure"})),
    ("kb/*", frozenset({"clojure"})),
    ("features/*", frozenset({"clojure"})),
    ("examples/*", frozenset({"clojure"})),
    ("templates/*", frozenset({"clojure"})),
    ("roots/*", frozenset({"clojure"})),
    ("jwks/*", frozenset({"clojure"})),
    ("probes/*", frozenset({"clojure"})),
    ("tickets/*", frozenset({"clojure"})),
    ("actors", frozenset({"clojure"})),
    ("roles.edn", frozenset({"clojure"})),
    ("oidc.edn", frozenset({"clojure"})),
    # The code, the skill it serves and the processes and corpus that the
    # process tests, the evidence job and the Lean oracle run.
    ("src/*", BINARY),
    ("cli/*", BINARY),
    ("skills/*", BINARY),
    ("processes/*", BINARY),
    ("corpus/*", CODE),
    ("dev/*.clj", CODE),
    # Prose, licences and lint configuration, which only lint and the
    # Baseline workflow read.
    ("*.md", frozenset()),
    ("LICENSES/*", frozenset()),
    ("LICENSE", frozenset()),
    ("REUSE.toml", frozenset()),
    ("CITATION.cff", frozenset()),
    ("CNAME", frozenset()),
    ("renovate.json5", frozenset()),
    ("typos.toml", frozenset()),
    (".gitignore", frozenset()),
    (".editorconfig", frozenset()),
    (".mailmap", frozenset()),
    (".markdownlint.yaml", frozenset()),
    (".yamllint.yaml", frozenset()),
)


def matches(path: str, pattern: str) -> bool:
    if "/" not in pattern and "/" in path:
        return False
    return fnmatch.fnmatchcase(path, pattern)


def classify(path: str) -> tuple[str | None, frozenset[str]]:
    """The pattern that decides a path, and the jobs it runs."""
    for pattern, jobs in RULES:
        if matches(path, pattern):
            return pattern, jobs | ALWAYS
    return None, EVERY_JOB


def jobs_for(paths: list[str]) -> tuple[dict[str, bool], list[tuple[str, str | None, frozenset[str]]]]:
    run = {job: job in ALWAYS for job in JOBS}
    reasons = []
    for path in paths:
        pattern, jobs = classify(path)
        reasons.append((path, pattern, jobs))
        for job in jobs:
            run[job] = True
    return run, reasons


def changed_paths(base: str, head: str) -> list[str]:
    out = subprocess.run(
        ["git", "diff", "--name-only", "--no-renames", base, head],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    return [line for line in out.splitlines() if line]


def _append(variable: str, text: str) -> None:
    target = os.environ.get(variable)
    if target:
        with open(target, "a", encoding="utf-8") as handle:
            handle.write(text)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", help="revision the change is compared against")
    parser.add_argument("--head", help="revision of the change")
    parser.add_argument("paths", nargs="*", help="changed paths")
    args = parser.parse_args(argv)
    if args.base or args.head:
        if not (args.base and args.head) or args.paths:
            parser.error("--base and --head go together, without paths")
        paths = changed_paths(args.base, args.head)
    else:
        paths = args.paths

    run, reasons = jobs_for(paths)
    lines = "".join(f"{job}={'true' if run[job] else 'false'}\n" for job in JOBS)
    sys.stdout.write(lines)
    _append("GITHUB_OUTPUT", lines)

    summary = ["## Jobs this pull request runs", ""]
    summary += [f"- {job}: {'runs' if run[job] else 'skipped'}" for job in JOBS]
    if reasons:
        summary += ["", "| Path | Rule | Jobs |", "| --- | --- | --- |"]
        summary += [
            f"| `{path}` | {f'`{pattern}`' if pattern else 'no rule: every job'} | {', '.join(sorted(jobs))} |"
            for path, pattern, jobs in reasons
        ]
    _append("GITHUB_STEP_SUMMARY", "\n".join(summary) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
