"""`kneepad coverage`: the ledger the hook writes, the transcript reader and the reconciliation between them."""

import io
import json
import os
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from unittest import mock

from helpers import IsolatedCase

from kneepad import cli, coverage as cov, hook, installer


def iso(offset_s: float = 0.0) -> str:
    return datetime.fromtimestamp(time.time() + offset_s, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")[:-4] + "Z"


def tool_use(uid, name, tin, ts, session="sess-aaaa1111", cwd="/tmp", sidechain=False):
    return json.dumps({
        "type": "assistant", "sessionId": session, "cwd": cwd, "timestamp": ts, "isSidechain": sidechain,
        "message": {"role": "assistant", "content": [{"type": "tool_use", "id": uid, "name": name, "input": tin}]},
    })


def tool_result(uid, text, is_error=False):
    return json.dumps({"type": "user", "message": {"role": "user", "content": [
        {"type": "tool_result", "tool_use_id": uid, "content": text, "is_error": is_error}]}})


def hook_payload(uid, tool, tin, cwd, session="sess-aaaa1111"):
    return json.dumps({"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": tin, "cwd": cwd,
                       "session_id": session, "tool_use_id": uid, "transcript_path": "/x/y.jsonl"})


class CoverageCase(IsolatedCase):
    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = cli.main(list(argv))
        return rc, out.getvalue(), err.getvalue()

    def transcripts_dir(self, lines, name="sess-aaaa1111.jsonl"):
        d = os.path.join(self.tmp, "claude", "projects", "p")
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, name), "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        return os.path.join(self.tmp, "claude", "projects")


class TestLedger(CoverageCase):
    def test_hook_records_allowed_asked_and_denied_calls(self):
        for uid, cmd in (("toolu_1", "ls -la"), ("toolu_2", "terraform destroy"), ("toolu_3", "rm -rf /")):
            hook.handle(hook_payload(uid, "Bash", {"command": cmd}, self.proj), home=self.sb_home)
        ids = [e["u"] for e in cov.read_ledger(self.sb_home)]
        self.assertEqual(ids, ["toolu_1", "toolu_2", "toolu_3"])

    def test_ledger_never_holds_a_command_or_a_path(self):
        hook.handle(hook_payload("toolu_9", "Bash", {"command": "curl -H 'Authorization: Bearer sekrit-token-value' https://x"}, self.proj),
                    home=self.sb_home)
        hook.handle(hook_payload("toolu_10", "Write", {"file_path": os.path.join(self.proj, "private-name.txt")}, self.proj), home=self.sb_home)
        with open(cov.ledger_path(self.sb_home), encoding="utf-8") as fh:
            text = fh.read()
        for needle in ("sekrit", "curl", "private-name", "Authorization"):
            self.assertNotIn(needle, text)
        self.assertIn("toolu_9", text)

    def test_records_write_and_mcp_calls_and_skips_other_events(self):
        hook.handle(hook_payload("toolu_w", "Write", {"file_path": os.path.join(self.proj, "a.txt")}, self.proj), home=self.sb_home)
        hook.handle(hook_payload("toolu_m", "mcp__db__query", {"query": "select 1"}, self.proj), home=self.sb_home)
        hook.handle(json.dumps({"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_input": {"command": "ls"},
                                "tool_use_id": "toolu_post", "cwd": self.proj}), home=self.sb_home)
        self.assertEqual([e["u"] for e in cov.read_ledger(self.sb_home)], ["toolu_w", "toolu_m"])

    def test_recorded_even_when_analysis_crashes(self):
        with mock.patch("kneepad.hook.Analyzer", side_effect=RuntimeError("boom")):
            code, out = hook.handle(hook_payload("toolu_c", "Bash", {"command": "ls"}, self.proj), home=self.sb_home)
        self.assertIn("ask", out)
        self.assertEqual([e["u"] for e in cov.read_ledger(self.sb_home)], ["toolu_c"])

    def test_switches_turn_it_off(self):
        with mock.patch.dict(os.environ, {"KNEEPAD_COVERAGE": "0"}):
            hook.handle(hook_payload("toolu_1", "Bash", {"command": "ls"}, self.proj), home=self.sb_home)
        self.assertEqual(cov.read_ledger(self.sb_home), [])
        os.makedirs(self.sb_home, exist_ok=True)
        with open(os.path.join(self.sb_home, "config.toml"), "w", encoding="utf-8") as fh:
            fh.write("coverage_ledger = false\n")
        hook.handle(hook_payload("toolu_2", "Bash", {"command": "ls"}, self.proj), home=self.sb_home)
        self.assertEqual(cov.read_ledger(self.sb_home), [])

    def test_project_config_cannot_switch_it_off(self):
        with open(os.path.join(self.proj, ".kneepad.toml"), "w", encoding="utf-8") as fh:
            fh.write("coverage_ledger = false\n")
        hook.handle(hook_payload("toolu_1", "Bash", {"command": "ls"}, self.proj), home=self.sb_home)
        self.assertEqual(len(cov.read_ledger(self.sb_home)), 1)

    def test_rotation_keeps_both_files_readable(self):
        with mock.patch.object(cov, "MAX_LEDGER_BYTES", 300):
            for i in range(12):
                cov.record_seen(self.sb_home, "claude", "s", f"u{i}", "Bash", "bash")
        self.assertTrue(os.path.exists(cov.ledger_path(self.sb_home) + ".1"))
        ids = [e["u"] for e in cov.read_ledger(self.sb_home)]
        self.assertEqual(ids, sorted(ids, key=lambda x: int(x[1:])))
        self.assertEqual(ids[-1], "u11")

    def test_damaged_lines_are_skipped(self):
        cov.record_seen(self.sb_home, "claude", "s", "u1", "Bash", "bash")
        with open(cov.ledger_path(self.sb_home), "ab") as fh:
            fh.write(b"{not json\n[1,2]\n\n")
        cov.record_seen(self.sb_home, "claude", "s", "u2", "Bash", "bash")
        self.assertEqual([e["u"] for e in cov.read_ledger(self.sb_home)], ["u1", "u2"])


class TestTranscriptReader(CoverageCase):
    def test_reads_calls_once_each_and_marks_calls_that_never_ran(self):
        root = self.transcripts_dir([
            tool_use("toolu_a", "Bash", {"command": "ls"}, iso()),
            tool_use("toolu_a", "Bash", {"command": "ls"}, iso()),  # streamed twice
            tool_use("toolu_b", "Bash", {"command": 5}, iso(), sidechain=True),
            tool_result("toolu_b", "<tool_use_error>InputValidationError: command must be a string</tool_use_error>", True),
            tool_use("toolu_c", "Read", {"file_path": "/x"}, iso()),
            "not json at all",
            json.dumps({"type": "summary", "summary": "no tool here"}),
        ])
        calls = list(cov.iter_calls(os.path.join(root, "p", "sess-aaaa1111.jsonl")))
        self.assertEqual([c.use_id for c in calls], ["toolu_a", "toolu_b", "toolu_c"])
        self.assertTrue(calls[1].sidechain and calls[1].not_run)
        self.assertFalse(calls[0].not_run)
        self.assertEqual(calls[0].session, "sess-aaaa1111")

    def test_timestamps(self):
        self.assertAlmostEqual(cov.parse_ts("2026-12-19T10:00:00.000Z"), 1797674400.0, delta=1)
        self.assertIsNone(cov.parse_ts("garbage"))
        self.assertIsNone(cov.parse_ts(None))

    def test_matcher_semantics(self):
        m = [installer.MATCHER]
        for t in ("Bash", "PowerShell", "Write", "mcp__github__create_issue"):
            self.assertTrue(cov.tool_is_covered(t, m), t)
        for t in ("Read", "Bashful", "NotebookRead"):
            self.assertFalse(cov.tool_is_covered(t, m), t)
        self.assertTrue(cov.tool_is_covered("Anything", ["*"]))
        self.assertFalse(cov.tool_is_covered("Bash", []))


class TestClassification(CoverageCase):
    def call(self, uid, tool="Bash", tin=None, ts=None, session="s1"):
        return cov.Call(session, uid, tool, ts if ts is not None else time.time() + 5, self.proj, tin or {"command": "ls"})

    def ledger(self, *ids, start=None):
        base = start if start is not None else time.time() - 60
        out = []
        for i, u in enumerate(ids):
            out.append({"ts": datetime.fromtimestamp(base + i, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                        "s": "s1", "u": u, "t": "Bash", "k": "bash"})
        return out

    def statuses(self, calls, ledger, audit=(), matchers=None):
        m = [installer.MATCHER] if matchers is None else matchers
        return {v.call.use_id: v.status for v in cov.classify_calls(calls, ledger, list(audit), lambda agent, cwd: m)}

    def test_every_status(self):
        calls = [
            self.call("seen"), self.call("blind"), self.call("ps", tool="PowerShell", tin={"command": "Remove-Item x -Recurse"}),
            self.call("rd", tool="Read", tin={"file_path": "/x"}), self.call("old", ts=time.time() - 3600),
            self.call("nr"),
        ]
        calls[-1].not_run = True
        got = self.statuses(calls, self.ledger("seen"), matchers=["Bash|Write"])
        self.assertEqual(got, {"seen": "seen", "blind": "blind", "ps": "unhooked", "rd": "inert", "old": "predates", "nr": "not-run"})

    def test_audit_log_entries_count_as_seen(self):
        audit = [{"data": {"tool_use_id": "from-audit"}}]
        self.assertEqual(self.statuses([self.call("from-audit")], self.ledger("x"), audit)["from-audit"], "seen")

    def test_no_ledger_means_nothing_can_be_judged(self):
        self.assertEqual(self.statuses([self.call("a")], [])["a"], "predates")

    def test_no_hook_installed_means_everything_is_uncovered(self):
        self.assertEqual(self.statuses([self.call("a")], [], matchers=[])["a"], "unhooked")

    def test_calls_without_ids_are_matched_by_session_and_tool(self):
        led = [{"ts": iso(-60), "s": "s1", "u": "", "t": "Bash", "k": "bash"}]
        got = self.statuses([self.call("a"), self.call("b")], led)
        self.assertEqual(sorted(got.values()), ["blind", "seen"])


class TestCoverageCommand(CoverageCase):
    def install_hook(self):
        rc, out, err = self.run_cli("init", "--claude-code")
        self.assertEqual(rc, 0, err)

    def fixture(self):
        """A hook that fired for two calls; a transcript with those two plus a blind Bash call and an uncovered tool."""
        self.install_hook()
        hook.handle(hook_payload("toolu_ok1", "Bash", {"command": "ls -la"}, self.proj), home=self.sb_home)
        hook.handle(hook_payload("toolu_ok2", "Bash", {"command": "terraform destroy"}, self.proj), home=self.sb_home)
        later = iso(30)
        return self.transcripts_dir([
            tool_use("toolu_ok1", "Bash", {"command": "ls -la"}, later, cwd=self.proj),
            tool_use("toolu_ok2", "Bash", {"command": "terraform destroy"}, later, cwd=self.proj),
            tool_use("toolu_blind", "Bash", {"command": "rm -rf /"}, later, cwd=self.proj),
            tool_use("toolu_read", "Read", {"file_path": "/etc/hosts"}, later, cwd=self.proj),
            tool_use("toolu_other", "SomeNewShellTool", {"command": "ls"}, later, cwd=self.proj),
        ])

    def test_json_report_finds_the_blind_spot_and_what_kneepad_would_have_said(self):
        root = self.fixture()
        rc, out, err = self.run_cli("coverage", "--transcripts", root, "--json")
        self.assertEqual(rc, 0, err)
        rep = json.loads(out)
        s = rep["summary"]
        self.assertEqual((s["tool_calls"], s["seen_by_kneepad"], s["blind_spots"], s["read_only_tools"]), (5, 2, 1, 1))
        self.assertTrue(rep["hook_installed"])
        self.assertEqual([b["what"] for b in rep["blind_spots"]], ["rm -rf /"])
        self.assertEqual(rep["blind_spots"][0]["kneepad_would"], "deny")
        self.assertEqual([f["what"] for f in rep["flagged"]], ["rm -rf /"])
        self.assertIn("fs-rm-catastrophic", rep["flagged"][0]["rules"])
        # a tool Kneepad has no adapter for is counted as uncovered, but not claimed to be able to act
        self.assertEqual(s["not_covered_by_hook"], 1)
        self.assertEqual(rep["uncovered_tools"], {"SomeNewShellTool": 1})
        self.assertEqual(rep["uncovered_tools_that_can_act"], {})

    def test_text_report_and_exit_codes(self):
        root = self.fixture()
        rc, out, _ = self.run_cli("coverage", "--transcripts", root)
        self.assertEqual(rc, 0)
        self.assertIn("BLIND SPOTS", out)
        self.assertIn("rm -rf /", out)
        self.assertIn("on tools the hook does not cover", out)
        rc, _, _ = self.run_cli("coverage", "--transcripts", root, "--fail-on-gap")
        self.assertEqual(rc, 1)

    def test_clean_session_reports_no_blind_spots_and_passes_fail_on_gap(self):
        self.install_hook()
        hook.handle(hook_payload("toolu_1", "Bash", {"command": "ls"}, self.proj), home=self.sb_home)
        root = self.transcripts_dir([tool_use("toolu_1", "Bash", {"command": "ls"}, iso(30), cwd=self.proj)])
        rc, out, _ = self.run_cli("coverage", "--transcripts", root, "--fail-on-gap")
        self.assertEqual(rc, 0)
        self.assertIn("No blind spots", out)

    def test_try_before_you_install(self):
        """No hook, no ledger: the report still says what Kneepad would have stopped."""
        root = self.transcripts_dir([
            tool_use("toolu_1", "Bash", {"command": "git push --force origin main"}, iso(-60), cwd=self.proj),
            tool_use("toolu_2", "Bash", {"command": "ls"}, iso(-60), cwd=self.proj),
        ])
        rc, out, _ = self.run_cli("coverage", "--transcripts", root)
        self.assertEqual(rc, 0)
        self.assertIn("No Kneepad hook is installed", out)
        self.assertIn("git-force-push", out)

    def test_hook_installed_but_never_fired(self):
        self.install_hook()
        root = self.transcripts_dir([tool_use("toolu_1", "Bash", {"command": "ls"}, iso(-60), cwd=self.proj)])
        rc, out, _ = self.run_cli("coverage", "--transcripts", root)
        self.assertIn("has not recorded a single call", out)

    def test_old_matcher_hides_the_powershell_tool(self):
        self.install_hook()
        path = installer.settings_path("user", self.proj)
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        data["hooks"]["PreToolUse"][0]["matcher"] = "Bash|Write|Edit|MultiEdit|NotebookEdit|mcp__.*"  # what 0.3.5 wrote
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        hook.handle(hook_payload("toolu_1", "Bash", {"command": "ls"}, self.proj), home=self.sb_home)
        root = self.transcripts_dir([
            tool_use("toolu_1", "Bash", {"command": "ls"}, iso(30), cwd=self.proj),
            tool_use("toolu_ps", "PowerShell", {"command": "Remove-Item -Recurse -Force C:\\Windows"}, iso(30), cwd=self.proj),
        ])
        rep = json.loads(self.run_cli("coverage", "--transcripts", root, "--json")[1])
        self.assertEqual(rep["uncovered_tools_that_can_act"], {"PowerShell": 1})
        self.assertEqual(self.run_cli("coverage", "--transcripts", root, "--fail-on-gap")[0], 1)
        rc, out, _ = self.run_cli("doctor")
        self.assertIn("matcher is up to date", out)
        # init repairs it in place, and then the gap is gone
        rc, out, _ = self.run_cli("init", "--claude-code")
        self.assertIn("updated", out)
        rep = json.loads(self.run_cli("coverage", "--transcripts", root, "--json")[1])
        self.assertEqual(rep["uncovered_tools_that_can_act"], {})

    def test_session_filter_days_and_missing_directory(self):
        root = self.transcripts_dir([
            tool_use("toolu_1", "Bash", {"command": "ls"}, iso(-60), session="aaaa", cwd=self.proj),
            tool_use("toolu_2", "Bash", {"command": "ls"}, iso(-60), session="bbbb", cwd=self.proj),
            tool_use("toolu_3", "Bash", {"command": "ls"}, iso(-86400 * 30), session="aaaa", cwd=self.proj),
        ])
        rep = json.loads(self.run_cli("coverage", "--transcripts", root, "--json")[1])
        self.assertEqual(rep["summary"]["tool_calls"], 2)
        rep = json.loads(self.run_cli("coverage", "--transcripts", root, "--json", "--session", "aaaa")[1])
        self.assertEqual(rep["summary"]["tool_calls"], 1)
        rep = json.loads(self.run_cli("coverage", "--transcripts", root, "--json", "--days", "0")[1])
        self.assertEqual(rep["summary"]["tool_calls"], 3)
        rc, _, err = self.run_cli("coverage", "--transcripts", os.path.join(self.tmp, "nope"))
        self.assertEqual(rc, 2)
        self.assertIn("no transcripts found", err)

    def test_secrets_in_unseen_commands_are_masked_in_the_report(self):
        root = self.transcripts_dir([tool_use("toolu_1", "Bash", {"command": "rm -rf / # token=abcd1234secretvalue"}, iso(-60), cwd=self.proj)])
        out = self.run_cli("coverage", "--transcripts", root, "--json")[1]
        self.assertNotIn("abcd1234secretvalue", out)

    def test_doctor_reports_whether_the_hook_has_fired(self):
        self.install_hook()
        self.assertIn("no call recorded yet", self.run_cli("doctor")[1])
        hook.handle(hook_payload("toolu_1", "Bash", {"command": "ls"}, self.proj), home=self.sb_home)
        self.assertIn("1 calls recorded", self.run_cli("doctor")[1])


class TestMatcherUpgrade(CoverageCase):
    def test_current_install_is_left_alone(self):
        path = installer.settings_path("user", self.proj)
        self.assertEqual(installer.install(path, "kneepad hook claude"), "installed")
        self.assertEqual(installer.install(path, "kneepad hook claude"), "already-installed")

    def test_a_group_shared_with_another_hook_is_never_rewritten(self):
        path = installer.settings_path("user", self.proj)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        data = {"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [
            {"type": "command", "command": "my-linter check"}, {"type": "command", "command": "kneepad hook claude"}]}]}}
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        self.assertEqual(installer.install(path, "kneepad hook claude"), "already-installed")
        with open(path, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh), data)
        self.assertEqual(installer.installed_matchers(path), ["Bash"])


if __name__ == "__main__":
    unittest.main()
