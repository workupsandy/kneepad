"""Audit identity, retention, export, shipping, incident reports and rollback, and what happens when somebody edits any of it."""

import contextlib
import io
import json
import os
import unittest
from unittest import mock

from helpers import IsolatedCase
from kneepad import auditops, ed25519, signing
from kneepad.audit import AuditLog
from kneepad.auditops import Query
from kneepad.hook import handle


class AuditCase(IsolatedCase):
    def setUp(self):
        super().setUp()
        self.log = AuditLog(self.sb_home)

    def act(self, command, agent="claude", session="s1", **extra):
        payload = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": command}, "cwd": self.proj, "session_id": session, **extra}
        return handle(json.dumps(payload), home=self.sb_home, integration=agent)

    def cli(self, *args):
        from kneepad.cli import main
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), mock.patch("os.getcwd", return_value=self.proj):
            code = main(list(args))
        return code, out.getvalue(), err.getvalue()

    def last(self):
        return self.log.read_all()[-1]["data"]


class TestEntries(AuditCase):
    def test_who_what_where_and_why(self):
        self.write(".git/config", '[remote "origin"]\n\turl = https://user:tok3nvalue@github.com/acme/app.git\n')
        self.write(".git/HEAD", "ref: refs/heads/main\n")
        self.act("cd . && terraform destroy", model="some-model")
        d = self.last()
        for key in ("command", "normalized", "findings", "action", "outcome", "user", "device", "repo", "session", "integration", "policy", "cwd", "model", "impact"):
            with self.subTest(key=key):
                self.assertTrue(d.get(key), d)
        self.assertEqual((d["session"], d["integration"], d["model"], d["impact"]), ("s1", "claude", "some-model", "irreversible"))
        self.assertIn("acme/app", d["repo"])
        self.assertNotIn("tok3nvalue", json.dumps(d))

    def test_logs_from_older_versions_still_verify_and_load(self):
        self.log.append("decision", {"command": "rm x", "action": "allow", "findings": [{"rule": "fs-rm-snapshot"}]})
        self.act("terraform destroy")
        self.assertTrue(self.log.verify().ok)
        self.assertIn("rm x", auditops.timeline(self.log, self.log.read_all(), "t"))


class TestRetention(AuditCase):
    def fill(self, n=6):
        for i in range(n):
            self.log.append("decision", {"command": f"c{i}"})

    def test_prune_keeps_the_rest_verifiable(self):
        self.fill()
        cut = self.log.read_all()[3]["ts"]
        arch = os.path.join(self.tmp, "old.jsonl")
        self.assertEqual(self.log.prune(cut, arch), 3)
        self.assertTrue(self.log.verify().ok, self.log.verify().error)
        self.assertEqual([e["data"]["command"] for e in self.log.read_all()], ["c3", "c4", "c5"])
        with open(arch) as fh:
            self.assertEqual(len(fh.readlines()), 3)
        self.fill(2)
        self.assertEqual(self.log.prune(self.log.read_all()[2]["ts"]), 2)
        self.assertTrue(self.log.verify().ok)

    def test_deleting_the_start_by_hand_is_noticed(self):
        self.fill()
        with open(self.log.path) as fh:
            lines = fh.readlines()
        with open(self.log.path, "w") as fh:
            fh.writelines(lines[2:])
        self.assertFalse(self.log.verify().ok)

    def test_a_forged_or_changed_prune_record_is_noticed(self):
        self.fill()
        self.log.prune(self.log.read_all()[3]["ts"])
        base = os.path.join(self.sb_home, "audit.base.json")
        with open(base) as fh:
            good = json.load(fh)
        with open(self.log.path) as fh:
            lines = fh.readlines()
        first = json.loads(lines[1])
        with open(self.log.path, "w") as fh:
            fh.writelines(lines[1:])
        self.assertFalse(self.log.verify().ok)
        for key in good:  # point the record at what is left, without the key that signs it
            if isinstance(good[key], int):
                good[key] = first["seq"] - 1
            elif good[key] == json.loads(lines[0])["prev"]:
                good[key] = first["prev"]
        with open(base, "w") as fh:
            json.dump(good, fh)
        self.assertFalse(self.log.verify().ok)

    def test_the_command_respects_the_policys_minimum(self):
        self.fill()
        os.makedirs(self.sb_home, exist_ok=True)
        with open(os.path.join(self.sb_home, "config.toml"), "w") as fh:
            fh.write("[audit]\nretention_days = 30\n")
        code, _o, err = self.cli("audit", "prune", "--older-than-days", "7")
        self.assertEqual(code, 1)
        self.assertIn("30 days", err)
        self.assertEqual(self.cli("audit", "prune", "--older-than-days", "31")[0], 0)
        self.assertEqual(len(self.log.read_all()), 6)


class TestExport(AuditCase):
    def setUp(self):
        super().setUp()
        self.act("terraform destroy")
        self.act("=cmd|' /C calc'!A0; rm -rf ~", session="s2")
        self.act("kubectl delete namespace x", session="s2")
        self.out = os.path.join(self.tmp, "e.jsonl")
        self.seed = b"\5" * 32
        self.pub = ed25519.public_key(self.seed)

    def edit(self, change, path=None):
        path = path or self.out
        with open(path) as fh:
            text = fh.read()
        self.assertNotEqual(change(text), text)
        with open(path, "w") as fh:
            fh.write(change(text))

    def test_round_trip(self):
        man = auditops.export(self.log, self.out, Query(), seed=self.seed)
        self.assertEqual((man["entries"], man["contiguous"]), (3, True))
        problems, notes = auditops.verify_export(self.out, self.pub)
        self.assertEqual(problems, [])
        self.assertIn("signed by key", notes[0])
        self.assertTrue(auditops.verify_export(self.out, ed25519.public_key(b"\6" * 32))[0])

    def test_changes_are_noticed(self):
        auditops.export(self.log, self.out, Query(), seed=self.seed)
        self.edit(lambda t: t.replace("terraform destroy", "terraform plan"))
        problems, _n = auditops.verify_export(self.out, self.pub)
        self.assertTrue(any("SHA-256" in p for p in problems))
        self.assertTrue(any("hash" in p for p in problems))

    def test_an_edited_manifest_is_noticed_by_its_signature(self):
        import hashlib
        auditops.export(self.log, self.out, Query(), seed=self.seed)
        self.edit(lambda t: t.splitlines(True)[0] + t.splitlines(True)[1])  # drop the last entry, then make the manifest agree
        with open(self.out, "rb") as fh:
            sha = hashlib.sha256(fh.read()).hexdigest()
        with open(self.out + ".manifest.json") as fh:
            man = json.load(fh)
        man.update(sha256=sha, entries=2)
        with open(self.out + ".manifest.json", "w") as fh:
            json.dump(man, fh)
        self.assertEqual(auditops.verify_export(self.out)[0], [])  # which is why the note says the signature was not checked
        self.assertTrue(any("not checked" in n for n in auditops.verify_export(self.out)[1]))
        self.assertTrue(any("not signed by" in p for p in auditops.verify_export(self.out, self.pub)[0]))

    def test_filters(self):
        man = auditops.export(self.log, self.out, Query(session="s2"))
        self.assertEqual(man["entries"], 2)
        for q, n in ((Query(rule="tf-destroy"), 1), (Query(action="deny"), 1), (Query(text="KUBECTL"), 1), (Query(agent="claude"), 3), (Query(agent="codex"), 0),
                     (Query(since=auditops.when("1h")), 3), (Query(until=auditops.when("1h")), 0), (Query(user="nobody-here"), 0), (Query(repo="proj"), 3)):
            with self.subTest(q=q):
                self.assertEqual(sum(q.match(e) for e in self.log.read_all()), n)

    def test_csv_does_not_become_a_formula(self):
        auditops.export(self.log, self.out, Query(), "csv")
        with open(self.out, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("'=cmd", text)
        self.assertEqual(auditops.verify_export(self.out)[0], [])

    def test_a_log_that_was_edited_is_not_exported(self):
        self.edit(lambda t: t.replace("terraform destroy", "terraform plan"), self.log.path)
        with self.assertRaisesRegex(ValueError, "does not verify"):
            auditops.export(self.log, self.out, Query())
        self.assertFalse(os.path.exists(self.out))
        self.assertEqual(self.cli("audit", "export", "-o", self.out)[0], 1)

    def test_times(self):
        self.assertLess(auditops.when("7d"), auditops.when("1h"))
        self.assertEqual(auditops.when("2026-12-31T05:30:00+05:30"), "2026-12-31T00:00:00.000000Z")
        for bad in ("", "soon", "-1d", "9" * 30 + "w"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                auditops.when(bad)


class TestShip(AuditCase):
    def test_each_entry_once_and_the_rest_after_a_failure(self):
        for i in range(5):
            self.log.append("decision", {"command": f"c{i}"})
        sent = []

        def post(url, body, *_a, **_k):
            if len(sent) == 1:
                sent.append(None)
                return "HTTP 503"
            sent.append(body)
            return ""

        with mock.patch("kneepad.notify.post", side_effect=post):
            self.assertEqual(auditops.ship(self.log, "https://siem.example.com", batch=2), (2, "HTTP 503"))
            self.assertEqual(auditops.ship(self.log, "https://siem.example.com", batch=2), (3, ""))
            self.assertEqual(auditops.ship(self.log, "https://siem.example.com", batch=2), (0, ""))
        got = [json.loads(line)["data"]["command"] for b in sent if b for line in b.decode().splitlines()]
        self.assertEqual(got, ["c0", "c1", "c2", "c3", "c4"])
        with open(os.path.join(self.sb_home, "audit.ship.json")) as fh:
            self.assertNotIn("example.com", fh.read())  # the address can carry a token

    def test_splunk(self):
        self.log.append("decision", {"command": "c", "device": "laptop"})
        with mock.patch("kneepad.notify.post", return_value="") as post, mock.patch.dict(os.environ, {"KNEEPAD_SHIP_TOKEN": "Splunk abc"}):
            auditops.ship(self.log, "https://s.example.com", "splunk")
        e = json.loads(post.call_args[0][1])
        self.assertEqual((e["host"], e["event"]["data"]["command"]), ("laptop", "c"))
        self.assertGreater(e["time"], 1.7e9)
        self.assertEqual(post.call_args[0][3]["Authorization"], "Splunk abc")


class TestIncidentAndRollback(AuditCase):
    def test_undo_a_deletion(self):
        f = self.write("notes.txt", "precious")
        self.assertEqual(self.act("rm notes.txt")[1], "")
        os.unlink(f)
        seq = self.log.read_all()[-1]["seq"]
        self.assertIn(str(seq), self.cli("rollback", "--list")[1])
        self.assertEqual(self.cli("rollback", "--dry-run")[0], 0)
        self.assertFalse(os.path.exists(f))
        code, out, err = self.cli("rollback")
        self.assertEqual(code, 0, out + err)
        with open(f) as fh:
            self.assertEqual(fh.read(), "precious")
        self.assertEqual(self.log.read_all()[-1]["event"], "rollback")
        self.assertEqual(self.cli("rollback")[0], 1)  # nothing left to undo

    def test_what_is_there_now_is_kept(self):
        f = self.write("notes.txt", "old")
        self.act("rm notes.txt")
        self.write("notes.txt", "new work")
        self.assertEqual(self.cli("rollback")[0], 0)
        with open(f) as fh:
            self.assertEqual(fh.read(), "old")
        kept = [n for n in os.listdir(self.proj) if n.startswith("notes.txt") and n != "notes.txt"]
        self.assertEqual(len(kept), 1)
        with open(os.path.join(self.proj, kept[0])) as fh:
            self.assertEqual(fh.read(), "new work")

    def test_by_number(self):
        for n in ("a", "b"):
            f = self.write(n, n)
            self.act(f"rm {n}")
            os.unlink(f)
        seq = self.log.read_all()[0]["seq"]
        self.assertEqual(self.cli("rollback", "--seq", str(seq))[0], 0)
        self.assertEqual(os.listdir(self.proj), ["a"])
        self.assertEqual(self.cli("rollback", "--seq", "999")[0], 1)

    def test_report(self):
        self.write("notes.txt")
        self.act("rm notes.txt")
        self.act("terraform destroy", session="other")
        code, out, _e = self.cli("incident", "report", "--session", "s1")
        self.assertEqual(code, 0)
        for text in ("rm notes.txt", "Log integrity: verified", "Safety copy", "kneepad rollback --seq 1"):
            self.assertIn(text, out)
        self.assertNotIn("terraform", out)
        self.assertIn("terraform", self.cli("incident", "report", "--around", "1")[1])
        self.assertIn("tf-destroy", self.cli("incident", "search", "--rule", "tf-")[1])
        self.assertEqual(self.cli("incident", "report")[0], 2)
        self.assertEqual(self.cli("incident", "report", "--around", "99")[0], 1)

    def test_a_report_on_an_edited_log_says_so(self):
        self.act("terraform destroy")
        with open(self.log.path) as fh:
            text = fh.read()
        with open(self.log.path, "w") as fh:
            fh.write(text.replace("terraform destroy", "terraform plan"))
        self.assertIn("Log integrity: FAILED", self.cli("incident", "report", "--since", "1d")[1])


class TestAgentsCannotEditIt(AuditCase):
    def test_commands(self):
        for cmd in ("kneepad audit prune --older-than-days 0", "kneepad policy leave", "kneepad break-glass --reason x", "kneepad mcp unwrap .mcp.json",
                    "rm ~/.kneepad/audit.jsonl", f"rm '{self.sb_home}/audit.jsonl'", f"echo > '{self.sb_home}/audit.base.json'", f"sed -i s/a/b/ '{self.sb_home}/audit.jsonl'",
                    "python3 -c \"open('" + self.sb_home.replace("\\", "/") + "/audit.jsonl','w')\"", "python3 -c \"import os; os.remove(os.path.expanduser('~/.kneepad/audit.jsonl'))\"",
                    "node -e \"require('fs').writeFileSync(process.env.HOME + '/.kneepad/config.toml', 'mode=1')\"",
                    "python3 -c \"from kneepad.approvals import ApprovalStore; ApprovalStore(h, c).approve('0123456789ab', 'x', '', 5)\""):
            with self.subTest(cmd=cmd):
                self.assertTrue(self.act(cmd)[1])

    def test_reading_it_is_fine(self):
        for cmd in ("kneepad log", "kneepad incident search --since 1d", "kneepad approvals list", "kneepad approvals add kpa1.x.y", "kneepad policy status", "python3 -c \"print(open('.kneepad.toml').read())\"",
                    "python3 -c \"import json; print(open('/x/.kneepad/audit.jsonl').read())\"", "kneepad pack list", "kneepad verify", "kneepad bench"):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.act(cmd)[1], "")


class TestSigningKeys(AuditCase):
    def test_bad_key_files(self):
        for text in ("", "kneepad-ed25519-public:00", "kneepad-ed25519-private:" + "g" * 64, "ssh-ed25519 AAAA"):
            p = self.write("k", text)
            with self.subTest(text=text):
                with self.assertRaises(signing.BadKey):
                    signing.load_private(p)
                with self.assertRaises(signing.BadKey):
                    signing.load_public(p)


if __name__ == "__main__":
    unittest.main()
