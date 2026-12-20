"""Cursor hook contract: failClosed, one JSON object on stdout, and the doctor and init repair paths (0.3.10)."""

import json
import os
import subprocess
import sys
import unittest

from helpers import IsolatedCase

from kneepad import hook, integrations
from kneepad.cli import run_doctor

EVENTS = ("beforeShellExecution", "beforeMCPExecution")


def _read(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _write(path, data):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh)


def _hooks_path(case) -> str:
    return integrations.path_for("cursor", "project", case.proj)


class TestCursorFailClosed(IsolatedCase):
    def test_install_sets_fail_closed_on_both_events(self):
        integrations.install_target("cursor", "project", self.proj)
        hooks = _read(_hooks_path(self))["hooks"]
        for ev in EVENTS:
            self.assertTrue(all(e.get("failClosed") is True for e in hooks[ev]), ev)

    def test_init_repairs_an_entry_without_fail_closed(self):
        integrations.install_target("cursor", "project", self.proj)
        path = _hooks_path(self)
        data = _read(path)
        for ev in EVENTS:
            for e in data["hooks"][ev]:
                e["failClosed"] = False
        _write(path, data)
        self.assertEqual(integrations.fail_open_events("cursor", "project", self.proj), list(EVENTS))
        self.assertEqual(integrations.install_target("cursor", "project", self.proj)[0], "updated")
        self.assertEqual(integrations.fail_open_events("cursor", "project", self.proj), [])
        self.assertEqual(integrations.install_target("cursor", "project", self.proj)[0], "already-installed")

    def test_repair_leaves_other_hooks_alone(self):
        path = _hooks_path(self)
        os.makedirs(os.path.dirname(path))
        _write(path, {"version": 1, "hooks": {"beforeShellExecution": [{"command": "./audit.sh"}]}})
        integrations.install_target("cursor", "project", self.proj)
        lst = _read(path)["hooks"]["beforeShellExecution"]
        self.assertEqual(lst[0], {"command": "./audit.sh"})
        self.assertTrue(lst[1]["failClosed"])

    def test_doctor_fails_on_a_fail_open_hook(self):
        integrations.install_target("cursor", "project", self.proj)
        path = _hooks_path(self)
        data = _read(path)
        del data["hooks"]["beforeShellExecution"][0]["failClosed"]
        _write(path, data)
        items = [i for i in run_doctor(self.proj) if i[1] == "cursor hook fails closed"]
        self.assertEqual(len(items), 1)
        self.assertIs(items[0][0], False)
        self.assertIn("beforeShellExecution", items[0][2])

    def test_doctor_is_quiet_on_a_good_install(self):
        integrations.install_target("cursor", "project", self.proj)
        self.assertEqual([i for i in run_doctor(self.proj) if i[1] == "cursor hook fails closed"], [])

    def test_other_targets_are_never_reported(self):
        self.assertEqual(integrations.fail_open_events("copilot", "project", self.proj), [])


class TestCursorStdout(IsolatedCase):
    def _one_object(self, text):
        d = json.loads(text)  # raises on any extra text
        self.assertIsInstance(d, dict)
        return d

    def _run(self, payload, cwd=None, raw=None):
        env = dict(os.environ)
        env.pop("PYTHONPATH", None)
        src = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")
        env["PYTHONPATH"] = src
        return subprocess.run([sys.executable, "-m", "kneepad", "hook", "cursor"],
                              input=raw if raw is not None else json.dumps(payload), capture_output=True, text=True,
                              cwd=cwd or self.proj, env=env, timeout=60)

    def test_allow_deny_are_single_json_objects(self):
        ok = self._run({"hook_event_name": "beforeShellExecution", "command": "ls", "cwd": self.proj})
        self.assertEqual(self._one_object(ok.stdout), {"permission": "allow"})
        bad = self._run({"hook_event_name": "beforeShellExecution", "command": "rm -rf ~", "cwd": self.proj})
        d = self._one_object(bad.stdout)
        self.assertEqual(d["permission"], "deny")
        self.assertEqual(bad.returncode, 2)

    def test_garbage_input_still_answers_one_json_object(self):
        r = self._run(None, raw="this is not json")
        self.assertEqual(self._one_object(r.stdout)["permission"], "deny")

    def test_bad_project_config_warns_on_stderr_only(self):
        with open(os.path.join(self.proj, ".kneepad.toml"), "w") as fh:
            fh.write("this is = = not toml\n[[[")
        r = self._run({"hook_event_name": "beforeShellExecution", "command": "ls", "cwd": self.proj})
        self.assertEqual(self._one_object(r.stdout), {"permission": "allow"})

    def test_hook_handle_matches(self):
        rc, out = hook.handle(json.dumps({"hook_event_name": "beforeShellExecution", "command": "ls", "cwd": self.proj}),
                              home=self.sb_home, integration="cursor")
        self.assertEqual((rc, self._one_object(out)), (0, {"permission": "allow"}))


if __name__ == "__main__":
    unittest.main()
