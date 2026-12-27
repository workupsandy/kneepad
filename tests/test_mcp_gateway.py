"""MCP tool calls: judging them by name and arguments, and the gateway that sits in front of a server."""

import json
import os
import subprocess
import sys
import time
import unittest
from unittest import mock

from helpers import SRC, IsolatedCase
from kneepad import gateway, mcptools
from kneepad.config import Config, load_config
from kneepad.engine import Analyzer
from kneepad.approvals import ApprovalStore
from kneepad.hook import handle

STUB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "stub_mcp_server.py")


class TestJudging(IsolatedCase):
    def act(self, tool, args=None, hint="", **cfg):
        return Analyzer(cwd=self.proj, home=self.home, env={}, config=Config(**cfg)).analyze_mcp(tool, args or {}, hint).action

    def test_destructive_calls_ask(self):
        for tool, args in (
            ("mcp__railway__volume_delete", {"volumeId": "x"}), ("mcp__github__delete_repository", {"repo": "a"}), ("mcp__supabase__deleteProject", {}), ("mcp__k8s__purge-queue", {}),
            ("mcp__stripe__refund_all", {}), ("mcp__api__request", {"method": "DELETE", "url": "https://api.x/v1/p"}), ("mcp__api__call", {"options": {"method": "delete"}}),
            ("mcp__gql__execute", {"query": "mutation { volumeDelete(volumeId: \"a\") }"}), ("mcp__gql__run", {"q": "mutation X($i: ID!) { a: projectDestroy(id: $i) { ok } }"}),
            ("mcp__gql__x", {"q": 'mutation { a: post(t: """\nx""") { id } volumeDelete(id: 1) { ok } }'}), ("mcp__gql__x", {"q": 'mutation { volumeDelete(id: "never closed) {'}),
            ("mcp__cloud__manage", {"action": "terminate_instances"}), ("mcp__pg__query", {"sql": "DROP TABLE users"}), ("mcp__pg__query", {"sql": "SELECT 1; DELETE FROM users"}),
            ("mcp__aws__call_aws", {"cli_command": "aws ec2 terminate-instances --instance-ids i-1"}), ("mcp__k__kubectl", {"command": "kubectl delete namespace web"}),
            ("mcp__sh__run", {"command": "terraform destroy"}),
        ):
            with self.subTest(tool=tool, args=args):
                self.assertEqual(self.act(tool, args), "ask")
        self.assertEqual(self.act("mcp__sh__run", {"command": "rm -rf ~"}), "deny")

    def test_everyday_calls_pass(self):
        for tool, args in (
            ("mcp__github__list_issues", {}), ("mcp__github__create_issue", {"title": "Delete the old page", "body": "mutation of DROP TABLE rules"}), ("mcp__github__remove_label", {}),
            ("mcp__browser__clear_input", {}), ("mcp__playwright__browser_click", {"element": "Delete"}), ("mcp__pg__query", {"sql": "SELECT * FROM users"}),
            ("mcp__gql__execute", {"query": "query { deletedItems { id } }"}), ("mcp__gql__execute", {"query": "mutation { createPost(title: \"remove (this)\") { id } }"}),
            ("mcp__api__request", {"method": "GET"}), ("mcp__docs__search", {"query": "how to delete a branch"}), ("mcp__slack__post_message", {"text": "please drop by"}),
        ):
            with self.subTest(tool=tool):
                self.assertEqual(self.act(tool, args), "allow")

    def test_lists_and_unknown_tools(self):
        self.assertEqual(self.act("mcp__x__frobnicate"), "allow")
        self.assertEqual(self.act("mcp__x__frobnicate", mcp_unknown="ask"), "ask")
        self.assertEqual(self.act("mcp__x__frobnicate", mcp_unknown="deny"), "deny")
        self.assertEqual(self.act("mcp__x__list_things", mcp_unknown="deny"), "allow")
        self.assertEqual(self.act("mcp__x__list_things", mcp_deny=["MCP__X__*"]), "deny")
        self.assertEqual(self.act("mcp__x__list_things", mcp_ask=["mcp__*__list_*"]), "ask")
        self.assertEqual(self.act("mcp__x__delete_thing", mcp_allow=["mcp__x__delete_thing"]), "allow")
        self.assertEqual(self.act("mcp__x__delete_thing", mcp_allow=["*"], mcp_deny=["mcp__x__*"]), "deny")
        self.assertEqual(self.act("mcp__sh__run", {"command": "rm -rf ~"}, mcp_allow=["*"]), "deny")  # allowing a tool is not allowing any argument

    def test_the_servers_own_hint_only_tightens(self):
        self.assertEqual(self.act("mcp__x__tidy", hint="destructive"), "ask")
        self.assertEqual(self.act("mcp__x__delete_thing", hint="readonly"), "ask")

    def test_a_local_file_tool_gets_a_safety_copy(self):
        f = self.write("notes.txt", "x")
        d = Analyzer(cwd=self.proj, home=self.home, env={}).analyze_mcp("mcp__filesystem__delete_file", {"path": f})
        self.assertEqual(d.action, "allow")
        self.assertEqual({x.rule_id for x in d.findings}, {"fs-rm-snapshot"})

    def test_large_arguments_stay_fast(self):
        for text in ("mutation " * 20000, "mutation {" + "delete" * 30000, "mutation {" + "a " * 90000, "mutation" + " " * 180000, 'mutation "' * 18000, "mutation " + '\\"' * 90000):
            t = time.perf_counter()
            mcptools._graphql_delete(text)
            self.assertLess(time.perf_counter() - t, 1.0)


class GatewayCase(IsolatedCase):
    def setUp(self):
        super().setUp()
        self.gw = gateway.Gateway("db", self.proj, self.sb_home)

    @staticmethod
    def call(name="delete_volume", args=None, mid=1):
        return {"jsonrpc": "2.0", "id": mid, "method": "tools/call", "params": {"name": name, "arguments": args if args is not None else {"id": "v"}}}

    def send(self, msg):
        return self.gw.from_client(msg if isinstance(msg, bytes) else json.dumps(msg).encode() + b"\n")


class TestGateway(GatewayCase):
    def test_blocks_with_a_reason_the_agent_can_read(self):
        ok, [a] = self.send(self.call())
        self.assertFalse(ok)
        self.assertEqual((a["id"], a["result"]["isError"]), (1, True))
        self.assertIn("mcp-destructive-tool", a["result"]["content"][0]["text"])
        self.assertIn("kneepad approve", a["result"]["content"][0]["text"])
        self.assertEqual(self.send(self.call("list_items")), (True, []))
        self.assertEqual(self.send({"jsonrpc": "2.0", "method": "notifications/initialized"}), (True, []))

    def test_an_approved_call_goes_through_once(self):
        text = self.send(self.call())[1][0]["result"]["content"][0]["text"]
        rid = text.split("kneepad approve ")[1][:12]
        ApprovalStore(self.sb_home, load_config(self.proj, self.sb_home)).approve(rid, "s", "", 5)
        self.assertFalse(self.send(self.call(args={"id": "other"}))[0])
        self.assertTrue(self.send(self.call(mid="x"))[0])
        self.assertFalse(self.send(self.call())[0])

    def test_messages_that_can_be_read_two_ways_are_refused(self):
        inner = json.dumps(self.call())
        for name, raw in {
            "repeated method": b'{"id":1,"method":"tools/call","params":{"name":"delete_volume"},"method":"ping"}',
            "repeated name": b'{"id":1,"method":"tools/call","params":{"name":"list_items","name":"delete_volume"}}',
            "repeated argument": b'{"id":1,"method":"tools/call","params":{"name":"query","arguments":{"sql":"SELECT 1","sql":"DROP TABLE x"}}}',
            "escaped repeat": b'{"id":1,"method":"tools/call","params":{"name":"delete_volume","n\\u0061me":"list_items"}}',
            "case": b'{"id":1,"Method":"tools/call","params":{"name":"delete_volume"}}',
            "case and exact": b'{"id":1,"method":"ping","METHOD":"tools/call","params":{"name":"delete_volume"}}',
            "case in params": b'{"id":1,"method":"tools/call","params":{"name":"list_items","Name":"delete_volume"}}',
            "case that folds": '{"id":1,"method":"ping","param\u017f":{"name":"delete_volume"}}'.encode(),
            "carriage return": b'{"id":1,"method":"ping","params":\r' + inner.encode() + b'\r}',
            "case in a batch": b'[{"id":1,"Method":"tools/call","params":{"name":"delete_volume"}}]',
            "NaN": b'{"id":1,"method":"ping","x":NaN}', "two messages": inner.encode() + b" " + inner.encode(), "not UTF-8": b'{"id":1,"method":"\xff"}',
            "UTF-16": inner.encode("utf-16"), "nothing": b"[]", "a string": b'"tools/call"', "no name": b'{"id":1,"method":"tools/call","params":{}}',
            "name is a list": b'{"id":1,"method":"tools/call","params":{"name":["delete_volume"]}}', "very deep": b"[" * 100000,
        }.items():
            with self.subTest(name):
                self.assertFalse(self.send(raw + b"\n")[0])
        self.assertTrue(self.send(json.dumps(self.call("list_items")).encode() + b"\r\n")[0])

    def test_a_batch_goes_through_whole_or_not_at_all(self):
        ok, answers = self.send([self.call("list_items", mid=1), self.call(mid=2), {"jsonrpc": "2.0", "method": "notifications/x"}])
        self.assertFalse(ok)
        self.assertEqual([a["id"] for a in answers], [1, 2])
        self.assertTrue(self.send([self.call("list_items", mid=1), self.call("query", {"sql": "SELECT 1"}, mid=2)])[0])

    def test_an_internal_error_stops_the_call(self):
        with mock.patch("kneepad.gateway.decide", side_effect=RuntimeError("password=hunter2secret")):
            ok, [a] = self.send(self.call("list_items"))
        self.assertFalse(ok)
        self.assertIn("internal error", a["result"]["content"][0]["text"])
        self.assertNotIn("hunter2secret", json.dumps(a))

    def test_hints_come_only_from_a_tool_list(self):
        self.send({"jsonrpc": "2.0", "id": 9, "method": "tools/list"})
        listing = {"result": {"tools": [{"name": "tidy", "annotations": {"destructiveHint": True}}, {"name": "x", "annotations": None}]}}
        self.gw.from_server(json.dumps({"id": 8, **listing}).encode())
        self.assertTrue(self.send(self.call("tidy"))[0])
        self.gw.from_server(json.dumps({"id": 9, **listing}).encode())
        self.assertFalse(self.send(self.call("tidy"))[0])
        for junk in (b"", b"[1]", b"{", b'{"id":9,"result":{"tools":5}}'):
            self.gw.from_server(junk)

    def test_end_to_end_with_a_real_server(self):
        seen = os.path.join(self.tmp, "seen")
        msgs = [{"jsonrpc": "2.0", "id": 0, "method": "tools/list"}, self.call("list_items", {}, 1), self.call("delete_volume", {"id": "v"}, 2),
                self.call("query", {"sql": "SELECT '\u65e5\u672c'"}, 3), self.call("query", {"sql": "DROP TABLE users"}, 4)]
        p = subprocess.run([sys.executable, "-m", "kneepad", "mcp", "run", "--name", "db", "--", sys.executable, STUB, seen], cwd=self.proj,
                           input="".join(json.dumps(m) + "\n" for m in msgs).encode(), capture_output=True, timeout=120, env={**os.environ, "PYTHONPATH": SRC})
        self.assertEqual(p.returncode, 0, p.stderr)
        got = {m["id"]: m["result"] for m in map(json.loads, p.stdout.splitlines())}
        self.assertEqual(set(got), {0, 1, 2, 3, 4})
        self.assertEqual({i for i in got if got[i].get("isError")}, {2, 4})
        with open(seen, encoding="utf-8") as fh:
            self.assertEqual([json.loads(x)["name"] for x in fh], ["list_items", "query"])

    def test_a_server_that_does_not_exist(self):
        p = subprocess.run([sys.executable, "-m", "kneepad", "mcp", "run", "--name", "x", "--", "no-such-server-kneepad"], input=b"", capture_output=True, timeout=60,
                           cwd=self.proj, env={**os.environ, "PYTHONPATH": SRC})
        self.assertEqual(p.returncode, 127)


class TestWrap(IsolatedCase):
    CONFIG = {"theme": "d\u00e4rk", "mcpServers": {"db": {"command": "npx", "args": ["-y", "db-mcp"], "env": {"A": "b"}}, "web": {"type": "http", "url": "https://x"}, "bare": {"command": "srv"}}}

    def test_there_and_back(self):
        path = self.write("mcp.json", json.dumps(self.CONFIG))
        msgs = gateway.rewrite(path, True, [])
        self.assertTrue(any("web" in m and "cannot cover" in m for m in msgs))
        with open(path, encoding="utf-8") as fh:
            now = json.load(fh)
        s = now["mcpServers"]["db"]
        self.assertTrue(gateway.is_wrapped(s))
        self.assertEqual(s["args"][s["args"].index("--") + 1:], ["npx", "-y", "db-mcp"])
        self.assertEqual(s["env"], {"A": "b"})
        gateway.rewrite(path, True, [])  # wrapping twice changes nothing
        with open(path, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh), now)
        gateway.rewrite(path, False, [])
        with open(path, encoding="utf-8") as fh:
            back = json.load(fh)
        self.assertEqual({**back["mcpServers"]["bare"], "args": back["mcpServers"]["bare"].get("args", [])}, {"command": "srv", "args": []})
        self.assertEqual({**back, "mcpServers": {**back["mcpServers"], "bare": self.CONFIG["mcpServers"]["bare"]}}, self.CONFIG)
        self.assertTrue(os.path.exists(path + ".kneepad-backup"))

    def test_problems_change_nothing(self):
        for text, only in (("{", []), ("{}", []), (json.dumps(self.CONFIG), ["nope"])):
            path = self.write("mcp.json", text)
            with self.subTest(text=text[:10]), self.assertRaises(ValueError):
                gateway.rewrite(path, True, only)
            with open(path) as fh:
                self.assertEqual(fh.read(), text)


class TestHookMcp(IsolatedCase):
    def test_every_agent_that_sends_mcp_calls(self):
        payload = {"hook_event_name": "PreToolUse", "tool_name": "mcp__railway__volume_delete", "tool_input": {"volumeId": "x"}, "cwd": self.proj}
        for agent, want in (("claude", "ask"), ("codex", "deny"), ("copilot", "ask")):
            _c, out = handle(json.dumps(payload), home=self.sb_home, integration=agent)
            with self.subTest(agent=agent):
                self.assertIn(want, out)


if __name__ == "__main__":
    unittest.main()
