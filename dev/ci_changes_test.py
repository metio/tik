#!/usr/bin/env python3
# SPDX-FileCopyrightText: The tik Authors
# SPDX-License-Identifier: 0BSD
"""Tests of dev/ci_changes.py: python3 dev/ci_changes_test.py"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

# The import leaves no __pycache__ beside the script.
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

import ci_changes  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "verify.yml"
# The jobs a pull request skips; the merge queue runs them before main moves.
MERGE_QUEUE_ONLY = {"tla", "lean", "process-tests", "evidence", "native-smoke", "native-builds", "image"}


def running(paths: list[str]) -> set[str]:
    run, _ = ci_changes.jobs_for(paths)
    return {job for job, on in run.items() if on}


class Rules(unittest.TestCase):
    def test_docs_only_runs_lint_alone(self):
        self.assertEqual(running(["docs/content/guides/first-steps.md", "README.md"]), {"lint"})

    def test_pages_the_tests_read_run_clojure(self):
        for page in (
            "docs/getting-started.md",
            "docs/content/runbooks/_index.md",
            "docs/content/decisions/_index.md",
        ):
            self.assertEqual(running([page]), {"clojure", "lint"}, page)

    def test_code_runs_everything_but_tla_and_image(self):
        self.assertEqual(running(["src/tik/stage.cljc"]), ci_changes.BINARY | {"lint"})

    def test_what_the_binary_is_not_built_from_skips_the_arm64_builds(self):
        for path in ("test/tik/stage_test.clj", "corpus/x.edn", "dev/bench.clj"):
            self.assertEqual(running([path]), ci_changes.CODE | {"lint"}, path)

    def test_the_lean_version_runs_the_test_that_compares_it(self):
        for path in ("formal/lean/.breto.edn", "formal/lean/lean-toolchain"):
            self.assertEqual(running([path]), {"clojure", "lean", "lint"}, path)

    def test_single_job_paths(self):
        self.assertEqual(running(["spec/MergeConvergence.tla"]), {"tla", "lint"})
        self.assertEqual(running(["formal/lean/TikModel/Counter.lean"]), {"lean", "lint"})
        self.assertEqual(running(["container/mkfifo/main.go"]), {"image", "lint"})
        self.assertEqual(running(["dev/native-smoke.sh"]), {"native-smoke", "native-builds", "lint"})
        self.assertEqual(running(["dev/native-skill-smoke.sh"]), {"native-builds", "lint"})
        self.assertEqual(running(["dev/native-tls-smoke.sh"]), {"native-builds", "lint"})
        self.assertEqual(running(["dev/native-smoke-controls.sh"]), {"native-smoke", "lint"})

    def test_unknown_path_runs_every_job(self):
        self.assertEqual(running(["something-new/file.txt"]), set(ci_changes.JOBS))
        self.assertEqual(running(["dev/build-native.sh"]), set(ci_changes.JOBS))

    def test_toolchain_and_workflows_run_every_job(self):
        for path in (".breto.edn", "deps.edn", "bb.edn", ".github/workflows/verify.yml",
                     ".github/actions/install/action.yml", "dev/ci_changes.py"):
            self.assertEqual(running([path]), set(ci_changes.JOBS), path)

    def test_top_level_patterns_do_not_match_nested_paths(self):
        # `*.md` names top-level prose; a Markdown file inside the code or the
        # skill is not prose the jobs may ignore.
        self.assertEqual(running(["skills/tik/SKILL.md"]), ci_changes.BINARY | {"lint"})
        self.assertEqual(running(["kb/runbooks/x.md"]), {"clojure", "lint"})

    def test_no_paths_runs_lint_alone(self):
        self.assertEqual(running([]), {"lint"})

    def test_every_rule_names_known_jobs(self):
        for pattern, jobs in ci_changes.RULES:
            self.assertLessEqual(jobs, set(ci_changes.JOBS), pattern)

    def test_every_rule_can_match(self):
        # A rule shadowed by an earlier one would never decide a path.
        for index, (pattern, _) in enumerate(ci_changes.RULES):
            sample = pattern.replace("*", "x/y")
            if "/" not in pattern:
                sample = pattern.replace("*", "x")
            first = next(p for p, _ in ci_changes.RULES if ci_changes.matches(sample, p))
            self.assertEqual(first, pattern, f"rule {index} {pattern} is shadowed by {first}")


class Workflow(unittest.TestCase):
    def test_every_job_has_an_output_and_a_gated_job(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        for job in ci_changes.JOBS:
            self.assertIn(
                f"{job}: ${{{{ steps.detect.outcome == 'success' && steps.detect.outputs.{job} || 'true' }}}}",
                text,
                job,
            )
            prefix = "github.event_name != 'pull_request' && " if job in MERGE_QUEUE_ONLY else ""
            self.assertRegex(
                text,
                rf"\n  {re.escape(job)}:\n(?:    .*\n)*?    if: {re.escape(prefix)}needs\.changes\.outputs\.{re.escape(job)} == 'true'\n",
                job,
            )

    def test_pull_requests_run_only_the_clojure_gates_and_lint(self):
        self.assertEqual(set(ci_changes.JOBS) - MERGE_QUEUE_ONLY, {"clojure", "lint"})

    def test_the_merge_queue_builds_no_macos_binaries(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        self.assertRegex(text, r"\n  native-builds:\n(?:    .*\n)*?    with:\n      darwin: false\n")

    def test_verify_waits_for_changes(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        needs = re.search(r"\n  verify:\n(?:    .*\n)*?    needs: \[([^\]]*)\]", text)
        self.assertIsNotNone(needs)
        listed = {n.strip() for n in needs.group(1).split(",")}
        self.assertEqual(listed, set(ci_changes.JOBS) | {"changes"})


class Cli(unittest.TestCase):
    def test_writes_outputs_and_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            output, summary = Path(tmp, "output"), Path(tmp, "summary")
            env = dict(os.environ, GITHUB_OUTPUT=str(output), GITHUB_STEP_SUMMARY=str(summary))
            subprocess.run(
                [sys.executable, str(ROOT / "dev" / "ci_changes.py"), "docs/x.md", "spec/A.tla"],
                check=True, env=env, capture_output=True,
            )
            lines = output.read_text().splitlines()
            self.assertEqual(len(lines), len(ci_changes.JOBS))
            self.assertIn("tla=true", lines)
            self.assertIn("clojure=false", lines)
            self.assertIn("`spec/*`", summary.read_text())

    def test_compares_two_revisions(self):
        with tempfile.TemporaryDirectory() as tmp:
            git = ["git", "-C", tmp, "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]
            subprocess.run(["git", "init", "-q", tmp], check=True)
            Path(tmp, "README.md").write_text("a\n")
            subprocess.run(git + ["add", "."], check=True)
            subprocess.run(git + ["commit", "-qm", "a"], check=True)
            Path(tmp, "spec").mkdir()
            Path(tmp, "spec", "A.tla").write_text("b\n")
            subprocess.run(git + ["add", "."], check=True)
            subprocess.run(git + ["commit", "-qm", "b"], check=True)
            ci_changes.ROOT = Path(tmp)
            try:
                self.assertEqual(ci_changes.changed_paths("HEAD^1", "HEAD"), ["spec/A.tla"])
            finally:
                ci_changes.ROOT = ROOT


if __name__ == "__main__":
    unittest.main()
