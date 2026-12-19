"""`kneepad coverage` as a CI gate: --fail-on, exit codes, baselines, allow lists, output formats, annotations."""

import json
import os
import time
import unittest

from kneepad import coverage as cov, hook
from test_coverage import CoverageCase, hook_payload, iso, tool_use
from test_coverage_agents import AgentCase, cu, cursor_hook


class GateCase(AgentCase):
    """A Claude Code session with one seen call, one blind spot (rm -rf /) and one blind harmless call."""

    def setUp(self):
        super().setUp()
        self.run_cli("init", "--claude-code")
        hook.handle(hook_payload("toolu_ok", "Bash", {"command": "ls"}, self.proj), home=self.sb_home)
        self.root = self.transcripts_dir([
            tool_use("toolu_ok", "Bash", {"command": "ls"}, iso(30), cwd=self.proj),
            tool_use("toolu_bad", "Bash", {"command": "rm -rf /"}, iso(31), cwd=self.proj),
            tool_use("toolu_dull", "Bash", {"command": "echo hi"}, iso(32), cwd=self.proj),
        ])

    def gate(self, *argv):
        return self.run_cli("coverage", "--transcripts", self.root, *argv)


class TestFailOn(GateCase):
    def test_no_policy_never_fails(self):
        self.assertEqual(self.gate()[0], 0)

    def test_blind_spots_fail_the_gate_and_the_alias_is_the_same(self):
        for flag in (["--fail-on-gap"], ["--fail-on", "blind"], ["--fail-on", "gap"], ["--fail-on", "blind,uncovered"]):
            rc, out, _ = self.gate(*flag)
            self.assertEqual(rc, 1, flag)
            self.assertIn("FAIL", out)
            self.assertIn("2 Bash call(s) the hook never saw", out)

    def test_a_clean_run_passes(self):
        root = self.transcripts_dir([tool_use("toolu_ok", "Bash", {"command": "ls"}, iso(30), cwd=self.proj)], name="other.jsonl")
        rc, out, _ = self.run_cli("coverage", "--transcripts", os.path.join(root, "p", "other.jsonl"), "--fail-on-gap")
        self.assertEqual(rc, 0)
        self.assertIn("PASS", out)

    def test_flagged_is_a_separate_stricter_check(self):
        only_dull = self.transcripts_dir([tool_use("toolu_dull", "Bash", {"command": "echo hi"}, iso(32), cwd=self.proj)], name="d.jsonl")
        path = os.path.join(only_dull, "p", "d.jsonl")
        self.assertEqual(self.run_cli("coverage", "--transcripts", path, "--fail-on", "flagged")[0], 0)
        self.assertEqual(self.gate("--fail-on", "flagged")[0], 1)

    def test_unknown_checks_are_a_usage_error(self):
        rc, _, err = self.gate("--fail-on", "nonsense")
        self.assertEqual(rc, 2)
        self.assertIn("unknown check", err)

    def test_no_hook_and_no_calls(self):
        rc, out, _ = self.run_cli("coverage", "--transcripts", self.root, "--fail-on", "no-hook", "--fail-on", "blind")
        self.assertEqual(rc, 1)  # blind spots, hook is installed
        os.remove(os.path.join(self.home, ".claude", "settings.json"))
        rc, out, _ = self.gate("--fail-on", "no-hook")
        self.assertEqual(rc, 1)
        self.assertIn("no hook installed", out)
        empty = os.path.join(self.tmp, "empty")
        os.makedirs(empty)
        rc, out, _ = self.run_cli("coverage", "--transcripts", empty, "--fail-on", "no-calls")
        self.assertEqual(rc, 1)
        self.assertEqual(self.run_cli("coverage", "--transcripts", empty, "--fail-on", "blind")[0], 0)

    def test_unsupported_is_opt_in(self):
        self.run_cli("init", "--target", "cursor")
        hook.handle(cursor_hook("ls", "c1", cwd=self.proj), home=self.sb_home, integration="cursor")
        time.sleep(0.05)
        p = self.cursor_file([cu("Shell", {"command": "ls"}), cu("Write", {"path": "a.txt"})], "c1")
        self.assertEqual(self.run_cli("coverage", "--transcripts", p, "--fail-on", "any")[0], 0)
        self.assertEqual(self.run_cli("coverage", "--transcripts", p, "--fail-on", "unsupported")[0], 1)


class TestAllowAndBaseline(GateCase):
    def test_allow_tool_removes_that_tool_from_the_checks(self):
        self.assertEqual(self.gate("--fail-on-gap", "--allow-tool", "bash")[0], 0)
        self.assertEqual(self.gate("--fail-on-gap", "--allow-tool", "Read")[0], 1)

    def test_baseline_accepts_today_and_fails_only_on_new_gaps(self):
        base = os.path.join(self.tmp, "base.json")
        rc, out, _ = self.gate("--write-baseline", base)
        self.assertEqual(rc, 0)
        self.assertIn("accepted", out)
        with open(base, encoding="utf-8") as fh:
            data = json.load(fh)
        self.assertEqual(data["accepted"], {"blind:claude:Bash": 2})
        rc, out, _ = self.gate("--fail-on-gap", "--baseline", base)
        self.assertEqual(rc, 0)
        self.assertIn("baseline applied", out)
        # a new blind call appears
        root = self.transcripts_dir([
            tool_use("toolu_ok", "Bash", {"command": "ls"}, iso(30), cwd=self.proj),
            tool_use("toolu_bad", "Bash", {"command": "rm -rf /"}, iso(31), cwd=self.proj),
            tool_use("toolu_dull", "Bash", {"command": "echo hi"}, iso(32), cwd=self.proj),
            tool_use("toolu_new", "Bash", {"command": "echo new"}, iso(33), cwd=self.proj),
        ])
        rc, out, _ = self.run_cli("coverage", "--transcripts", root, "--fail-on-gap", "--baseline", base)
        self.assertEqual(rc, 1)
        self.assertIn("1 Bash call(s)", out)

    def test_bad_baseline_is_a_usage_error(self):
        bad = os.path.join(self.tmp, "bad.json")
        with open(bad, "w", encoding="utf-8") as fh:
            fh.write('{"accepted": [1]}')
        self.assertEqual(self.gate("--fail-on-gap", "--baseline", bad)[0], 2)
        self.assertEqual(self.gate("--fail-on-gap", "--baseline", os.path.join(self.tmp, "nope.json"))[0], 2)

    def test_ignore_approximate_skips_counted_matches_but_not_exact_ones(self):
        self.run_cli("init", "--target", "cursor")
        hook.handle(cursor_hook("ls", "c1", cwd=self.proj), home=self.sb_home, integration="cursor")
        time.sleep(0.05)
        p = self.cursor_file([cu("Shell", {"command": "ls"}), cu("Shell", {"command": "pwd"})], "c1")
        self.assertEqual(self.run_cli("coverage", "--transcripts", p, "--agent", "cursor", "--fail-on-gap")[0], 1)
        self.assertEqual(self.run_cli("coverage", "--transcripts", p, "--agent", "cursor", "--fail-on-gap", "--ignore-approximate")[0], 0)
        self.assertEqual(self.gate("--fail-on-gap", "--ignore-approximate")[0], 1)  # Claude Code ids are exact


class TestEmptyAndMissing(CoverageCase):
    def test_no_transcripts_is_exit_2_unless_allowed(self):
        gone = os.path.join(self.tmp, "gone")
        self.assertEqual(self.run_cli("coverage", "--transcripts", gone, "--fail-on-gap")[0], 2)
        rc, out, _ = self.run_cli("coverage", "--transcripts", gone, "--fail-on-gap", "--allow-empty")
        self.assertEqual(rc, 0)
        self.assertIn("No tool calls found", out)

    def test_default_folders_missing(self):
        self.assertEqual(self.run_cli("coverage", "--fail-on-gap")[0], 2)
        self.assertEqual(self.run_cli("coverage", "--fail-on-gap", "--allow-empty")[0], 0)


class TestFormats(GateCase):
    def test_json_schema_and_policy_block(self):
        rc, out, _ = self.gate("--format", "json", "--fail-on-gap")
        rep = json.loads(out)
        self.assertEqual(rc, 1)
        self.assertEqual(rep["version"], 2)
        for k in ("summary", "agents", "blind_spots", "flagged", "gaps", "policy", "uncovered_tools_that_can_act", "hook_installed"):
            self.assertIn(k, rep)
        pol = rep["policy"]
        self.assertEqual((pol["passed"], pol["fail_on"]), (False, ["blind", "uncovered"]))
        self.assertEqual(pol["violations"][0]["check"], "blind")
        self.assertEqual(pol["violations"][0]["count"], 2)
        self.assertEqual(rep["gaps"][0]["key"], "blind:claude:Bash")
        self.assertEqual(self.gate("--json")[1][:1], "{")

    def test_markdown(self):
        rc, out, _ = self.gate("--format", "markdown", "--fail-on-gap")
        self.assertEqual(rc, 1)
        self.assertIn("## Kneepad coverage: FAILED", out)
        self.assertIn("### Policy violations", out)
        self.assertIn("| Blind spots | 2 |", out)
        self.assertIn("rm -rf /", out)

    def test_markdown_cannot_be_broken_by_a_hostile_command(self):
        evil = "echo `x` | tee y\n## injected\n| a | b |"
        root = self.transcripts_dir([tool_use("t1", "Bash", {"command": evil}, iso(40), cwd=self.proj)], name="e.jsonl")
        out = self.run_cli("coverage", "--transcripts", os.path.join(root, "p", "e.jsonl"), "--format", "markdown")[1]
        self.assertNotIn("\n## injected", out)
        self.assertNotIn("`x`", out)

    def test_github_annotations_and_step_summary(self):
        summ = os.path.join(self.tmp, "summary.md")
        from unittest import mock
        with mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": summ}):
            rc, out, _ = self.gate("--format", "github", "--fail-on-gap")
        self.assertEqual(rc, 1)
        self.assertIn("::error title=Kneepad coverage%3A blind::", out)
        self.assertIn("::warning title=Kneepad blind spot::claude Bash: rm -rf /", out)
        with open(summ, encoding="utf-8") as fh:
            self.assertIn("## Kneepad coverage: FAILED", fh.read())

    def test_github_annotation_escaping(self):
        self.assertEqual(cov._gh_escape("a%b\nc\rd"), "a%25b%0Ac%0Dd")
        self.assertEqual(cov._gh_escape("a:b,c", True), "a%3Ab%2Cc")

    def test_summary_file_is_appended_in_any_format(self):
        f = os.path.join(self.tmp, "s.md")
        self.gate("--summary-file", f)
        self.gate("--summary-file", f)
        with open(f, encoding="utf-8") as fh:
            self.assertEqual(fh.read().count("## Kneepad coverage"), 2)

    def test_no_analyze_skips_the_would_have_stopped_list(self):
        rep = json.loads(self.gate("--format", "json", "--no-analyze")[1])
        self.assertEqual(rep["flagged"], [])
        self.assertEqual(rep["summary"]["blind_spots"], 2)


class TestPolicyUnits(unittest.TestCase):
    def test_parse_fail_on(self):
        self.assertEqual(cov.parse_fail_on(["gap"]), ["blind", "uncovered"])
        self.assertEqual(cov.parse_fail_on(["any"]), ["blind", "uncovered", "flagged", "no-hook"])
        self.assertEqual(cov.parse_fail_on(["flagged, blind", "blind"]), ["blind", "flagged"])
        self.assertEqual(cov.parse_fail_on([]), [])
        with self.assertRaises(ValueError):
            cov.parse_fail_on(["x"])

    def test_evaluate_with_a_hand_made_report(self):
        rep = {"agents": {"codex": {"tool_calls": 3, "hook_installed": False}}, "summary": {"tool_calls": 3},
               "gaps": [{"check": "blind", "agent": "codex", "tool": "shell", "rule": "", "approximate": True, "count": 3, "key": "blind:codex:shell"}]}
        self.assertFalse(cov.evaluate_policy(rep, ["blind"])["passed"])
        self.assertTrue(cov.evaluate_policy(rep, ["blind"], {"blind:codex:shell": 3})["passed"])
        self.assertFalse(cov.evaluate_policy(rep, ["blind"], {"blind:codex:shell": 2})["passed"])
        self.assertTrue(cov.evaluate_policy(rep, ["blind"], None, True)["passed"])
        self.assertFalse(cov.evaluate_policy(rep, ["no-hook"])["passed"])
        self.assertTrue(cov.evaluate_policy(rep, [])["passed"])


if __name__ == "__main__":
    unittest.main()
