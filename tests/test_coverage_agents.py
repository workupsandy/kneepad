"""`kneepad coverage` for Codex CLI and Cursor: transcript readers, attribution, matching by counting, and unsupported edits."""

import json
import os
import time
import unittest


from kneepad import coverage as cov, hook
from test_coverage import CoverageCase, iso, tool_use

SID = "019add38-07f3-7e93-ae71-3e0095eb0315"


def cx(kind, payload, ts=None):
    return json.dumps({"timestamp": ts or iso(30), "type": kind, "payload": payload})


def cx_meta(sid=SID, cwd="/tmp"):
    return cx("session_meta", {"id": sid, "cwd": cwd, "cli_version": "0.130.0"})


def cx_call(cid, name, args, ts=None):
    return cx("response_item", {"type": "function_call", "name": name, "arguments": json.dumps(args), "call_id": cid}, ts)


def cu(name, tin, role="assistant"):
    return json.dumps({"role": role, "message": {"content": [{"type": "text", "text": "ok"}, {"type": "tool_use", "name": name, "input": tin}]}})


def codex_hook(cid, command, session=SID, cwd="/tmp", path="", tool="Bash"):
    return json.dumps({"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": {"command": command}, "cwd": cwd,
                       "session_id": session, "tool_use_id": cid, "transcript_path": path})


def cursor_hook(command, conv, path="", cwd="/tmp"):
    return json.dumps({"hook_event_name": "beforeShellExecution", "command": command, "conversation_id": conv,
                       "generation_id": "g", "workspace_roots": [cwd], "transcript_path": path})


class AgentCase(CoverageCase):
    def codex_file(self, lines, sid=SID):
        d = os.path.join(self.home, ".codex", "sessions", "2026", "12", "19")
        os.makedirs(d, exist_ok=True)
        p = os.path.join(d, f"rollout-2026-12-19T10-00-00-{sid}.jsonl")
        with open(p, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        return p

    def cursor_file(self, lines, conv="conv-1111"):
        d = os.path.join(self.home, ".cursor", "projects", "home-me-proj", "agent-transcripts", conv)
        os.makedirs(d, exist_ok=True)
        p = os.path.join(d, f"{conv}.jsonl")
        with open(p, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        return p

    def report(self, *argv):
        rc, out, err = self.run_cli("coverage", "--format", "json", *argv)
        self.assertIn(rc, (0, 1), err)
        return json.loads(out)


class TestCodexReader(AgentCase):
    def test_reads_the_shapes_codex_writes(self):
        p = self.codex_file([
            cx_meta(cwd=self.proj),
            cx_call("call_1", "shell", {"command": ["bash", "-lc", "ls -la"], "workdir": self.proj}),
            cx_call("call_2", "shell_command", {"command": "git status", "workdir": self.proj}),
            cx_call("call_3", "exec_command", {"cmd": "pwd"}),
            cx_call("call_1", "shell", {"command": ["bash", "-lc", "ls -la"]}),  # the same call twice
            cx("response_item", {"type": "local_shell_call", "call_id": "call_4", "action": {"type": "exec", "command": ["rm", "-rf", "build dir"]}}),
            cx("response_item", {"type": "custom_tool_call", "name": "apply_patch", "call_id": "call_5",
                                 "input": "*** Begin Patch\n*** Update File: src/a.py\n@@\n-x\n+y\n*** Add File: b.txt\n+z\n*** End Patch"}),
            cx("response_item", {"type": "function_call", "name": "mcp__github__create_issue", "arguments": "{\"title\":\"t\"}", "call_id": "call_6"}),
            cx("response_item", {"type": "function_call", "name": "update_plan", "arguments": "{}", "call_id": "call_7"}),
            cx("response_item", {"type": "function_call_output", "call_id": "call_1", "output": "x"}),
            cx("event_msg", {"type": "agent_message", "message": "hi"}),
            "not json",
        ])
        calls = list(cov.iter_calls_codex(p))
        self.assertEqual([c.use_id for c in calls], ["call_1", "call_2", "call_3", "call_4", "call_5", "call_6", "call_7"])
        by = {c.use_id: c for c in calls}
        self.assertEqual(by["call_1"].tin["command"], "ls -la")
        self.assertEqual(by["call_1"].cwd, self.proj)
        self.assertEqual(by["call_3"].tin["command"], "pwd")
        self.assertEqual(by["call_4"].tin["command"], "rm -rf 'build dir'")
        self.assertEqual((by["call_5"].kind, by["call_5"].supported, by["call_5"].tin["paths"]), ("write", False, ["src/a.py", "b.txt"]))
        self.assertEqual((by["call_6"].kind, by["call_6"].tool), ("mcp", "mcp__github__create_issue"))
        self.assertIsNone(by["call_7"].kind)
        self.assertTrue(all(c.agent == "codex" and c.session == SID for c in calls))

    def test_session_id_falls_back_to_the_file_name(self):
        p = self.codex_file([cx_call("call_1", "shell", {"command": "ls"})])
        self.assertEqual(next(cov.iter_calls_codex(p)).session, SID)

    def test_older_files_without_the_envelope(self):
        p = self.codex_file([json.dumps({"type": "function_call", "timestamp": iso(), "name": "shell", "arguments": "{\"command\":[\"ls\"]}", "call_id": "c9"})])
        c = next(cov.iter_calls_codex(p))
        self.assertEqual((c.use_id, c.tin["command"], c.kind), ("c9", "ls", "bash"))


class TestCursorReader(AgentCase):
    def test_reads_shell_mcp_edits_and_ignores_the_rest(self):
        p = self.cursor_file([
            cu("Shell", {"command": "git status", "description": "x"}),
            cu("Read", {"path": "/etc/hosts"}),
            cu("Write", {"path": os.path.join(self.proj, "a.txt"), "contents": "x"}),
            cu("CallMcpTool", {"server": "github", "toolName": "create_issue", "arguments": {"title": "t"}}),
            cu("StrReplace", {"path": "b.py", "old_string": "a", "new_string": "b"}),
            json.dumps({"role": "user", "message": {"content": [{"type": "text", "text": "hi"}]}}),
            json.dumps({"type": "turn_ended", "status": "success"}),
            "garbage",
        ])
        calls = list(cov.iter_calls_cursor(p))
        self.assertEqual([c.kind for c in calls], ["bash", None, "write", "mcp", "write"])
        self.assertEqual(calls[0].tin["command"], "git status")
        self.assertEqual(calls[3].tool, "mcp__github__create_issue")
        self.assertFalse(calls[2].supported)
        self.assertEqual({c.session for c in calls}, {"conv-1111"})
        self.assertTrue(all(not c.ids_real and c.ts is None and c.ts_est for c in calls))
        self.assertEqual(len({c.use_id for c in calls}), 5)


class TestSniffAndDiscovery(AgentCase):
    def test_sniff(self):
        cl = self.transcripts_dir([tool_use("toolu_1", "Bash", {"command": "ls"}, iso())])
        self.assertEqual(cov.sniff_agent(os.path.join(cl, "p", "sess-aaaa1111.jsonl")), "claude")
        self.assertEqual(cov.sniff_agent(self.codex_file([cx_meta(), cx_call("c", "shell", {"command": "ls"})])), "codex")
        self.assertEqual(cov.sniff_agent(self.cursor_file([cu("Shell", {"command": "ls"})])), "cursor")
        junk = os.path.join(self.tmp, "junk.jsonl")
        with open(junk, "w") as fh:
            fh.write('{"a":1}\n[1]\nnope\n')
        self.assertIsNone(cov.sniff_agent(junk))
        self.assertIsNone(cov.sniff_agent(os.path.join(self.tmp, "missing.jsonl")))

    def test_default_folders_are_searched_per_agent(self):
        self.codex_file([cx_meta(), cx_call("c1", "shell", {"command": "ls"})])
        self.cursor_file([cu("Shell", {"command": "ls"})])
        pairs, missing = cov.discover(["codex", "cursor"], None, None)
        self.assertEqual(sorted(a for a, _ in pairs), ["codex", "cursor"])
        self.assertEqual(missing, [])
        pairs, missing = cov.discover(["claude"], None, None)
        self.assertEqual(pairs, [])
        self.assertEqual(len(missing), 1)

    def test_codex_home_is_honoured(self):
        alt = os.path.join(self.tmp, "altcodex")
        os.makedirs(os.path.join(alt, "sessions"))
        from unittest import mock
        with mock.patch.dict(os.environ, {"CODEX_HOME": alt}):
            self.assertEqual(cov.default_transcript_root("codex"), os.path.join(alt, "sessions"))

    def test_explicit_paths_are_attributed_by_content_and_filtered_by_agent(self):
        self.codex_file([cx_meta(), cx_call("c1", "shell", {"command": "ls"})])
        self.cursor_file([cu("Shell", {"command": "ls"})])
        root = self.home
        pairs, _ = cov.discover(["codex", "cursor"], [root], None)
        self.assertEqual(sorted(a for a, _ in pairs), ["codex", "cursor"])
        pairs, _ = cov.discover(["cursor"], [root], None)
        self.assertEqual([a for a, _ in pairs], ["cursor"])

    def test_the_hook_can_point_at_a_transcript_outside_the_default_folders(self):
        p = os.path.join(self.tmp, "elsewhere", "t.jsonl")
        os.makedirs(os.path.dirname(p))
        with open(p, "w") as fh:
            fh.write(cu("Shell", {"command": "ls"}) + "\n")
        pairs, _ = cov.discover(["cursor"], None, None, [{"i": "cursor", "p": p, "ts": iso()}])
        self.assertEqual([os.path.realpath(p)], [q for _a, q in pairs])


class TestLedgerForOtherAgents(AgentCase):
    def test_codex_hook_records_every_tool_even_ones_kneepad_does_not_analyse(self):
        hook.handle(codex_hook("c1", "ls", path="/x/r.jsonl"), home=self.sb_home, integration="codex")
        hook.handle(json.dumps({"hook_event_name": "PreToolUse", "tool_name": "apply_patch", "tool_input": {"command": "*** Begin Patch"},
                                "session_id": SID, "tool_use_id": "c2", "cwd": self.proj}), home=self.sb_home, integration="codex")
        led = cov.read_ledger(self.sb_home)
        self.assertEqual([(e["i"], e["u"], e["k"]) for e in led], [("codex", "c1", "bash"), ("codex", "c2", "")])
        self.assertEqual(led[0]["p"], "/x/r.jsonl")

    def test_cursor_hook_records_conversation_and_transcript(self):
        hook.handle(cursor_hook("ls", "conv-1111", "/x/c.jsonl"), home=self.sb_home, integration="cursor")
        e = cov.read_ledger(self.sb_home)[0]
        self.assertEqual((e["i"], e["s"], e["k"], e["p"]), ("cursor", "conv-1111", "bash", "/x/c.jsonl"))


class TestMatching(AgentCase):
    def install(self, target):
        rc, out, err = self.run_cli("init", "--target", target)
        self.assertEqual(rc, 0, err)

    def test_codex_exact_by_call_id_when_the_ids_agree(self):
        self.install("codex")
        hook.handle(codex_hook("call_1", "ls", cwd=self.proj), home=self.sb_home, integration="codex")
        p = self.codex_file([cx_meta(cwd=self.proj), cx_call("call_1", "shell", {"command": "ls"}), cx_call("call_2", "shell", {"command": "rm -rf /"})])
        rep = self.report("--agent", "codex", "--transcripts", p)
        a = rep["agents"]["codex"]
        self.assertEqual((a["tool_calls"], a["seen"], a["blind"], a["hook_installed"]), (2, 1, 1, True))
        self.assertEqual(rep["blind_spots"][0]["what"], "rm -rf /")
        self.assertEqual(rep["blind_spots"][0]["kneepad_would"], "deny")
        self.assertTrue(rep["blind_spots"][0]["approximate"])

    def test_codex_by_counting_when_the_hook_ids_differ(self):
        self.install("codex")
        for i, cmd in enumerate(["ls", "pwd"]):
            hook.handle(codex_hook(f"hook-{i}", cmd, cwd=self.proj), home=self.sb_home, integration="codex")
        p = self.codex_file([cx_meta(cwd=self.proj), cx_call("call_a", "shell", {"command": "ls"}), cx_call("call_b", "shell", {"command": "pwd"}),
                             cx_call("call_c", "shell", {"command": "terraform destroy"})])
        a = self.report("--agent", "codex", "--transcripts", p)["agents"]["codex"]
        self.assertEqual((a["seen"], a["blind"], a["matched_by_counting"]), (2, 1, 2))

    def test_counting_uses_the_transcript_path_when_session_ids_differ(self):
        self.install("codex")
        p = self.codex_file([cx_meta(cwd=self.proj), cx_call("call_a", "shell", {"command": "ls"})])
        hook.handle(codex_hook("h1", "ls", session="some-other-id", cwd=self.proj, path=p), home=self.sb_home, integration="codex")
        a = self.report("--agent", "codex", "--transcripts", p)["agents"]["codex"]
        self.assertEqual((a["seen"], a["blind"]), (1, 0))

    def test_codex_patches_are_unsupported_and_analysed_but_never_a_blind_spot(self):
        self.install("codex")
        hook.handle(codex_hook("h0", "ls", cwd=self.proj), home=self.sb_home, integration="codex")
        patch = f"*** Begin Patch\n*** Update File: {os.path.join(self.home, '.ssh', 'authorized_keys')}\n@@\n-a\n+b\n*** End Patch"
        p = self.codex_file([cx_meta(cwd=self.proj), cx("response_item", {"type": "custom_tool_call", "name": "apply_patch", "call_id": "p1", "input": patch})])
        rep = self.report("--agent", "codex", "--transcripts", p)
        self.assertEqual(rep["summary"]["unsupported_by_agent"], 1)
        self.assertEqual(rep["summary"]["blind_spots"], 0)
        self.assertEqual(rep["uncovered_tools_that_can_act"], {})

    def test_codex_without_a_hook_is_everything_uncovered(self):
        p = self.codex_file([cx_meta(cwd=self.proj), cx_call("call_a", "shell", {"command": "ls"})])
        rep = self.report("--agent", "codex", "--transcripts", p)
        self.assertFalse(rep["agents"]["codex"]["hook_installed"])
        self.assertEqual(rep["summary"]["not_covered_by_hook"], 1)

    def test_cursor_counting_marks_the_missing_call_approximate(self):
        self.install("cursor")
        conv = "conv-1111"
        for cmd in ("ls", "pwd"):
            hook.handle(cursor_hook(cmd, conv, cwd=self.proj), home=self.sb_home, integration="cursor")
        time.sleep(0.05)
        p = self.cursor_file([cu("Shell", {"command": "ls"}), cu("Shell", {"command": "pwd"}), cu("Shell", {"command": "git push --force origin main"})], conv)
        rep = self.report("--agent", "cursor", "--transcripts", p)
        a = rep["agents"]["cursor"]
        self.assertEqual((a["tool_calls"], a["seen"], a["blind"]), (3, 2, 1))
        self.assertTrue(rep["blind_spots"][0]["approximate"])
        self.assertIn(rep["flagged"][0]["kneepad_would"], ("ask", "deny"))

    def test_cursor_file_edits_are_unsupported_not_a_gap(self):
        self.install("cursor")
        hook.handle(cursor_hook("ls", "conv-1111", cwd=self.proj), home=self.sb_home, integration="cursor")
        time.sleep(0.05)
        p = self.cursor_file([cu("Shell", {"command": "ls"}), cu("Write", {"path": os.path.join(self.proj, "a.txt")}), cu("StrReplace", {"path": "b.py"}),
                              cu("Read", {"path": "/etc/passwd"})])
        rep = self.report("--agent", "cursor", "--transcripts", p)
        s = rep["summary"]
        self.assertEqual((s["seen_by_kneepad"], s["unsupported_by_agent"], s["blind_spots"], s["read_only_tools"]), (1, 2, 0, 1))
        rc, _, _ = self.run_cli("coverage", "--agent", "cursor", "--transcripts", p, "--fail-on-gap")
        self.assertEqual(rc, 0)

    def test_old_cursor_transcripts_predate_tracking(self):
        self.install("cursor")
        hook.handle(cursor_hook("ls", "other", cwd=self.proj), home=self.sb_home, integration="cursor")
        p = self.cursor_file([cu("Shell", {"command": "rm -rf /"})])
        old = time.time() - 3 * 86400
        os.utime(p, (old, old))
        rep = self.report("--agent", "cursor", "--transcripts", p, "--days", "0")
        self.assertEqual((rep["summary"]["blind_spots"], rep["summary"]["before_tracking_began"]), (0, 1))

    def test_one_run_over_all_three_agents(self):
        self.install("codex")
        self.install("cursor")
        self.run_cli("init", "--claude-code")
        hook.handle(json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "ls"}, "cwd": self.proj,
                                "session_id": "sess-aaaa1111", "tool_use_id": "toolu_1"}), home=self.sb_home)
        hook.handle(codex_hook("call_1", "ls", cwd=self.proj), home=self.sb_home, integration="codex")
        hook.handle(cursor_hook("ls", "conv-1111", cwd=self.proj), home=self.sb_home, integration="cursor")
        time.sleep(0.05)
        self.codex_file([cx_meta(cwd=self.proj), cx_call("call_1", "shell", {"command": "ls"}), cx_call("call_2", "shell", {"command": "ls"})])
        self.cursor_file([cu("Shell", {"command": "ls"})])
        self.transcripts_dir([tool_use("toolu_1", "Bash", {"command": "ls"}, iso(30), cwd=self.proj),
                                     tool_use("toolu_2", "Bash", {"command": "ls"}, iso(30), cwd=self.proj)])
        os.makedirs(os.path.join(self.home, ".claude"), exist_ok=True)
        from unittest import mock
        with mock.patch.dict(os.environ, {"CLAUDE_CONFIG_DIR": os.path.join(self.tmp, "claude")}):
            rep = self.report()
        self.assertEqual(sorted(rep["agents"]), ["claude", "codex", "cursor"])
        self.assertEqual({a: i["blind"] for a, i in rep["agents"].items()}, {"claude": 1, "codex": 1, "cursor": 0})
        self.assertEqual(rep["summary"]["tool_calls"], 5)


if __name__ == "__main__":
    unittest.main()
