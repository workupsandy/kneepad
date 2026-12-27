"""Approvals: what they are bound to, reuse, expiry, forgery, signed approvals and break-glass."""

import contextlib
import io
import json
import os
import subprocess
import sys
import threading
import time
import unittest
from unittest import mock

from helpers import SRC, IsolatedCase
from kneepad import approvals, ed25519, identity, notify, signing
from kneepad.approvals import ApprovalError, ApprovalStore, make_token
from kneepad.audit import AuditLog
from kneepad.config import load_config
from kneepad.hook import handle

RISKY = "terraform destroy"


class ApprovalCase(IsolatedCase):
    def setUp(self):
        super().setUp()
        clean = mock.patch.dict(os.environ)
        clean.start()
        self.addCleanup(clean.stop)
        for k in ("GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "CI", "KNEEPAD_APPROVAL", "KNEEPAD_HEADLESS"):  # this suite itself runs in CI
            os.environ.pop(k, None)

    def config(self, text):
        os.makedirs(self.sb_home, exist_ok=True)
        with open(os.path.join(self.sb_home, "config.toml"), "w") as fh:
            fh.write(text)

    def store(self):
        return ApprovalStore(self.sb_home, load_config(self.proj, self.sb_home))

    def hook(self, command, cwd=None, agent="codex", tool="Bash", tin=None):
        """(decision, reason) of an agent that cannot ask unless told otherwise."""
        payload = {"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": tin or {"command": command}, "cwd": cwd or self.proj, "session_id": "s1"}
        _code, out = handle(json.dumps(payload), home=self.sb_home, integration=agent)
        if not out:
            return "allow", ""
        o = json.loads(out)["hookSpecificOutput"]
        return o["permissionDecision"], o["permissionDecisionReason"]

    def request(self, command=RISKY, **kw):
        action, reason = self.hook(command, **kw)
        self.assertEqual(action, "deny")
        return reason.split("kneepad approve ")[1][:12]


class TestBinding(ApprovalCase):
    def test_allows_exactly_that_once(self):
        rid = self.request()
        self.store().approve(rid, "sandy", "planned", 5)
        self.assertEqual(self.hook(RISKY)[0], "allow")
        self.assertEqual(self.hook(RISKY)[0], "deny")
        last = [e["data"] for e in AuditLog(self.sb_home).read_all() if e["event"] == "decision"]
        self.assertEqual([d["outcome"] for d in last], ["ask", "allow", "ask"])
        self.assertEqual((last[1]["approval"]["approver"], last[1]["approval"]["reason"], last[1]["approval"]["method"]), ("sandy", "planned", "local"))

    def test_any_difference_needs_its_own_approval(self):
        self.store().approve(self.request(), "s", "", 5)
        sub = os.path.join(self.proj, "sub")
        os.makedirs(sub)
        for cmd in ("terraform destroy ", "terraform  destroy", "terraform destroy -target=x", "terraform destroy; ls", "tofu destroy"):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.hook(cmd)[0], "deny")
        self.assertEqual(self.hook(RISKY, cwd=sub)[0], "deny")
        with mock.patch("kneepad.identity.user", return_value="mallory"):
            self.assertEqual(self.hook(RISKY)[0], "deny")
        with mock.patch("kneepad.identity.socket.gethostname", return_value="other"):
            self.assertEqual(self.hook(RISKY)[0], "deny")
        self.assertEqual(self.hook(RISKY)[0], "allow")  # none of the tries above used it up

    def test_a_script_changed_after_approval_is_not_covered(self):
        p = self.write("wipe.sh", "terraform destroy -auto-approve\n")
        cmd = "bash wipe.sh"
        self.store().approve(self.request(cmd), "s", "", 5, uses=2)
        self.assertEqual(self.hook(cmd)[0], "allow")
        with open(p, "a") as fh:
            fh.write("aws s3 rb s3://data --force\n")
        self.assertEqual(self.hook(cmd)[0], "deny")

    def test_a_sql_file_changed_after_approval_is_not_covered(self):
        p = self.write("m.sql", "DROP TABLE a;")
        self.store().approve(self.request("psql -f m.sql"), "s", "", 5)
        with open(p, "w") as fh:
            fh.write("DROP TABLE a; DROP TABLE b;")
        self.assertEqual(self.hook("psql -f m.sql")[0], "deny")

    def test_an_environment_that_became_production_is_not_covered(self):
        kube = self.write(".kube/config", "current-context: staging\n", base=self.home)
        cmd = "kubectl delete namespace web"
        self.store().approve(self.request(cmd), "s", "", 5)
        with open(kube, "w") as fh:
            fh.write("current-context: production\n")
        self.assertEqual(self.hook(cmd)[0], "deny")

    def test_mcp_calls_are_bound_to_their_arguments(self):
        call = dict(tool="mcp__railway__volume_delete", tin={"volumeId": "staging-1"})
        self.store().approve(self.request("", **call), "s", "", 5)
        self.assertEqual(self.hook("", tool=call["tool"], tin={"volumeId": "prod-1"})[0], "deny")
        self.assertEqual(self.hook("", **call)[0], "allow")

    def test_expiry(self):
        self.store().approve(self.request(), "s", "", 1)
        real = time.time
        with mock.patch("kneepad.approvals.time.time", side_effect=lambda: real() + 61):
            self.assertEqual(self.hook(RISKY)[0], "deny")

    def test_rules_that_cannot_be_overridden_cannot_be_approved(self):
        for cmd in ("rm -rf ~", "rm -rf /", "git push --force origin main", "kneepad approve 0123456789ab"):
            with self.subTest(cmd=cmd):
                action, reason = self.hook(cmd)
                self.assertEqual(action, "deny")
                self.assertNotIn("A person can allow", reason)

    def test_an_overridable_deny_can_be_approved_and_still_gets_its_safety_copy(self):
        self.config('[action_overrides]\nfs-rm-snapshot = "deny"\n')
        f = self.write("notes.txt", "precious")
        self.store().approve(self.request("rm notes.txt"), "s", "", 5)
        self.assertEqual(self.hook("rm notes.txt")[0], "allow")
        last = AuditLog(self.sb_home).read_all()[-1]["data"]
        self.assertEqual(len(last["snapshots"]), 1)
        self.assertTrue(os.path.exists(f))

    def test_claude_code_asks_itself_unless_nobody_is_there(self):
        self.assertNotIn("kneepad approve", self.hook(RISKY, agent="claude")[1])
        with mock.patch.dict(os.environ, {"KNEEPAD_HEADLESS": "1"}):
            action, reason = self.hook(RISKY, agent="claude")
        self.assertEqual(action, "ask")
        self.assertIn("kneepad approve", reason)


class TestReuseAndForgery(ApprovalCase):
    def test_parallel_uses_never_exceed_the_limit(self):
        s = self.store()
        s.approve(self.request(), "s", "", 5, uses=3)
        fp = s._names("grants")[0]
        got, gate = [], threading.Barrier(12)

        def take():
            g = ApprovalStore(self.sb_home, s.cfg)._load("grants", fp)
            gate.wait()
            got.append(ApprovalStore(self.sb_home, s.cfg)._consume(g))

        ts = [threading.Thread(target=take) for _ in range(12)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.assertEqual(sum(got), 3)

    def test_edited_records_do_not_count(self):
        s = self.store()
        rid = self.request()
        s.approve(rid, "s", "", 5)
        fp = s._names("grants")[0]
        path = os.path.join(s.root, "grants", fp + ".json")
        with open(path) as fh:
            good = json.load(fh)
        for change in ({"uses": 20}, {"expires": good["expires"] + 9999}, {"approver": "boss"}, {"mac": "0" * 64}, {"nonce": "0" * 32}):
            with self.subTest(change=change):
                with open(path, "w") as fh:
                    json.dump({**good, **change}, fh)
                self.assertEqual(self.hook(RISKY)[0], "deny")
        with open(path, "w") as fh:
            json.dump(good, fh)
        os.rename(path, os.path.join(s.root, "grants", "f" * 64 + ".json"))
        self.assertEqual(self.hook(RISKY)[0], "deny")

    def test_a_grant_from_another_machine_does_not_count(self):
        s = self.store()
        s.approve(self.request(), "s", "", 5)
        os.unlink(os.path.join(self.sb_home, "key"))  # a different install has a different key
        self.assertEqual(self.hook(RISKY)[0], "deny")

    def test_limits(self):
        rid = self.request()
        for kw in ({"minutes": 0}, {"minutes": -5}, {"minutes": 61}, {"minutes": 5, "uses": 0}, {"minutes": 5, "uses": 21}, {"minutes": 5, "uses": True}):
            with self.subTest(kw=kw), self.assertRaises(ApprovalError):
                self.store().approve(rid, "s", "", **kw)
        for bad in ("", "../../x", "ffffffffffff", "A" * 12):
            with self.subTest(bad=bad), self.assertRaises(ApprovalError):
                self.store().get_request(bad)

    def test_old_records_are_cleared(self):
        self.request()
        real = time.time
        with mock.patch("kneepad.approvals.time.time", side_effect=lambda: real() + 2 * 86400):
            self.request("terraform destroy -target=y")
            self.assertEqual(len(self.store()._names("requests")), 1)


class TestSigned(ApprovalCase):
    def setUp(self):
        super().setUp()
        self.seed = b"\7" * 32
        self.pub = signing.PUBLIC_PREFIX + ed25519.public_key(self.seed).hex()
        self.config(f'[approvals]\nrequire_signed = true\nmax_minutes = 30\n[approvals.approvers]\nalice = "{self.pub}"\n')

    def token(self, seed=None, name="alice", minutes=5, uses=1, **change):
        r = {**self.store().get_request(self.request()), **change}
        return make_token(r, seed or self.seed, name, "ok", minutes, uses)

    def test_a_signed_approval_works_once(self):
        t = self.token()
        self.store().store_signed(t)
        self.assertEqual([self.hook(RISKY)[0] for _ in range(2)], ["allow", "deny"])
        self.store().store_signed(t)  # adding it again does not refill it
        self.assertEqual(self.hook(RISKY)[0], "deny")

    def test_it_can_come_from_the_environment(self):
        with mock.patch.dict(os.environ, {"KNEEPAD_APPROVAL": self.token()}):
            self.assertEqual([self.hook(RISKY)[0] for _ in range(2)], ["allow", "deny"])

    def test_forged_or_stretched_approvals_are_refused(self):
        good = self.token()
        body = bytes.fromhex(good[5:].split(".")[0])
        longer = body.replace(b'"uses":1', b'"uses":9')
        for name, t in {"other key": self.token(seed=b"\x09" * 32), "unknown approver": self.token(name="mallory"), "too long": self.token(minutes=31),
                        "expired": self.token(minutes=-1), "edited": f"kpa1.{longer.hex()}.{good.rsplit('.', 1)[1]}", "junk": "kpa1.zz.zz", "empty": "",
                        "too many uses": self.token(uses=500)}.items():
            with self.subTest(name), self.assertRaises(ApprovalError):
                self.store().store_signed(t)

    def test_this_machines_own_key_is_not_enough(self):
        rid = self.request()
        s = self.store()
        with self.assertRaisesRegex(ApprovalError, "only signed"):
            s.approve(rid, "alice", "", 5)
        r = s.get_request(rid)
        now = int(time.time())
        for extra in ({}, {"token": "kpa1.00.00"}):  # a record forged with the local HMAC key, claiming to be signed
            s._write("grants", r["fingerprint"], {"fingerprint": r["fingerprint"], "id": rid, "approver": "alice", "reason": "", "granted": now, "expires": now + 60, "uses": 1,
                                                  "nonce": "a" * 32, "method": "signed", **extra})
            self.assertEqual(self.hook(RISKY)[0], "deny")

    def test_removing_an_approver_revokes_what_they_signed(self):
        self.store().store_signed(self.token())
        self.config('[approvals]\nrequire_signed = true\n')
        self.assertEqual(self.hook(RISKY)[0], "deny")

    def test_ci_approvals_follow_the_commit_not_the_runner(self):
        env = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": "o/r", "GITHUB_SHA": "abc"}
        with mock.patch.dict(os.environ, env):
            t = self.token()
            with mock.patch("kneepad.identity.socket.gethostname", return_value="another-runner"), mock.patch.dict(os.environ, {"KNEEPAD_APPROVAL": t}):
                with mock.patch.dict(os.environ, {"GITHUB_SHA": "def"}):
                    self.assertEqual(self.hook(RISKY)[0], "deny")
                self.assertEqual(self.hook(RISKY)[0], "allow")


class TestBreakGlass(ApprovalCase):
    def start(self, minutes=5.0, scope=None):
        s = self.store()
        return s.break_glass(scope or self.proj, identity.user(), identity.device(s.log.ensure_key()), "database is down", minutes)

    def test_lets_overridable_rules_through_on_the_record(self):
        self.start()
        for _ in range(3):
            self.assertEqual(self.hook(RISKY)[0], "allow")
        self.assertEqual(self.hook("rm -rf ~")[0], "deny")
        last = [e["data"] for e in AuditLog(self.sb_home).read_all()][-2]
        self.assertEqual((last["approval"]["method"], last["approval"]["reason"]), ("break-glass", "database is down"))
        self.assertTrue(self.store().end_break_glass())
        self.assertEqual(self.hook(RISKY)[0], "deny")

    def test_only_in_its_directory_and_time(self):
        self.start()
        other = os.path.join(self.tmp, "proj-two")  # shares a prefix with the project's path
        os.makedirs(other)
        self.assertEqual(self.hook(RISKY, cwd=other)[0], "deny")
        real = time.time
        with mock.patch("kneepad.approvals.time.time", side_effect=lambda: real() + 301):
            self.assertEqual(self.hook(RISKY)[0], "deny")

    def test_a_policy_can_forbid_it(self):
        self.start()
        for text in ("break_glass = false", "allowed = false", "require_signed = true"):
            self.config(f"[approvals]\n{text}\n")
            with self.subTest(text=text):
                self.assertEqual(self.hook(RISKY)[0], "deny")
                with self.assertRaises(ApprovalError):
                    self.start()

    def test_it_needs_a_reason(self):
        with self.assertRaises(ApprovalError):
            self.store().break_glass(self.proj, "u", "d", " ", 5)


class TestCommands(ApprovalCase):
    def cli(self, *args, person=True, answer="y"):
        from kneepad.cli import main
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), mock.patch("builtins.input", return_value=answer), \
                mock.patch("kneepad.cli_control._person", return_value="" if person else "needs a person at a terminal"), mock.patch("os.getcwd", return_value=self.proj):
            code = main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_approve(self):
        rid = self.request()
        self.assertIn(rid, self.cli("approvals", "list")[1])
        self.assertEqual(self.cli("approve", rid, person=False)[0], 1)
        self.assertEqual(self.cli("approve", rid, answer="")[0], 1)
        self.assertEqual(self.hook(RISKY)[0], "deny")
        code, out, _err = self.cli("approve", rid, "--reason", "planned")
        self.assertEqual(code, 0)
        self.assertIn(RISKY, out)
        self.assertEqual(self.hook(RISKY)[0], "allow")

    def test_what_is_shown_cannot_be_disguised(self):
        rid = self.request("terraform destroy # \x1b[2K\x1b[1A harmless \u202e txt")
        out = self.cli("approve", rid, answer="n")[1]
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\u202e", out)
        self.assertIn("\\x1b[2K", out)

    def test_an_approver_on_another_machine(self):
        key, req = os.path.join(self.tmp, "alice.key"), os.path.join(self.tmp, "r.json")
        pub, _kid = signing.generate(key)
        self.config(f'[approvals]\nrequire_signed = true\n[approvals.approvers]\nalice = "{pub}"\n')
        rid = self.request()
        with open(req, "w") as fh:
            fh.write(self.cli("approvals", "show", rid, "--json")[1])
        code, out, err = self.cli("approve", "--request", req, "--key", key, "--name", "alice", "--reason", "ok")
        self.assertEqual(code, 0, err)
        token = next(line for line in out.splitlines() if line.startswith("kpa1."))
        self.assertEqual(self.cli("approvals", "add", token)[0], 0)
        self.assertEqual(self.hook(RISKY)[0], "allow")

    def test_a_real_process_without_a_terminal_is_refused(self):
        rid = self.request()
        env = {**os.environ, "PYTHONPATH": SRC}
        for args in (["approve", rid], ["break-glass", "--reason", "because"], ["policy", "leave"]):
            p = subprocess.run([sys.executable, "-m", "kneepad", *args], input="y\n", capture_output=True, text=True, env=env, cwd=self.proj)
            with self.subTest(args=args):
                self.assertEqual(p.returncode, 1)
                self.assertIn("needs a person", p.stderr)


class TestWebhook(ApprovalCase):
    def test_sent_once_without_secrets_and_never_changes_the_decision(self):
        self.config('[approvals]\nwebhook = "https://hooks.example.com/T/SECRETPART"\nwebhook_format = "slack"\n')
        cmd = "API_TOKEN=abcd1234efgh terraform destroy"
        with mock.patch("kneepad.notify.post", return_value="HTTP 500") as post:
            self.assertEqual([self.hook(cmd)[0] for _ in range(2)], ["deny", "deny"])
        self.assertEqual(post.call_count, 1)
        text = json.loads(post.call_args[0][1])["text"]
        self.assertIn("terraform destroy", text)
        self.assertNotIn("abcd1234efgh", text)
        errors = [e["data"] for e in AuditLog(self.sb_home).read_all() if e["event"] == "error"]
        self.assertEqual(errors, [{"error": "approval webhook", "message": "HTTP 500"}])

    def test_post_refuses_plain_http_and_does_not_leak_the_url(self):
        self.assertIn("https", notify.post("http://example.com/x", b""))
        err = notify.post("https://127.0.0.1:1/SECRETPART", b"{}", timeout=2)
        self.assertTrue(err)
        self.assertNotIn("SECRETPART", err)

    def test_slack_text_cannot_ping_or_break_out(self):
        body = json.loads(notify.approval_message("x", {"action": "``` <!channel> &", "rules": []}, "slack"))["text"]
        self.assertNotIn("<!channel>", body)
        self.assertEqual(body.count("```"), 2)


if __name__ == "__main__":
    unittest.main()
