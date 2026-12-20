"""Regression tests for the 0.3.9 fixes (found by the round-1 test pass over 0.3.8)."""

import json
import os
import subprocess
import sys
import unittest
from unittest import mock

from helpers import GIT_ENV, IsolatedCase

from kneepad import hook, installer, integrations
from kneepad.adapters import _classify, command_text
from kneepad.config import Config
from kneepad.engine import Analyzer
from kneepad.util import command_is_stale, quote_exe

POSIX = os.name != "nt"


def _decision(out: str) -> str:
    """The verdict in a hook's stdout, whatever the agent's reply shape: '' (silent allow), deny, ask or allow."""
    if not out:
        return "allow"
    d = json.loads(out)
    return str(d.get("hookSpecificOutput", {}).get("permissionDecision") or d.get("permissionDecision") or d.get("decision")
               or d.get("permission") or ("deny" if d.get("cancel") else "allow"))


def _win(cwd=r"C:\Users\sandy\proj", home=r"C:\Users\sandy") -> Analyzer:
    env = {"USERPROFILE": home, "SystemRoot": r"C:\Windows", "PATH": r"C:\Windows\System32"}
    return Analyzer(config=Config(), cwd=cwd, env=env, home=home, platform="win32")


class TestCommandText(unittest.TestCase):
    def test_shapes(self):
        self.assertEqual(command_text({"command": "ls -la"}), "ls -la")
        self.assertEqual(command_text({"cmd": "ls -la"}), "ls -la")
        self.assertEqual(command_text({"command": ["bash", "-lc", "rm -rf ~"]}), "bash -lc 'rm -rf ~'")
        self.assertEqual(command_text({"command": ["rm", "-rf", "~"]}), "rm -rf '~'")
        self.assertEqual(command_text({"command": ["ls", 3]}), "ls 3")
        for empty in ({}, {"command": None}, {"command": ""}, {"command": []}, {"cmd": None}):
            self.assertEqual(command_text(empty), "")

    def test_unfamiliar_tool_carrying_a_command_is_a_shell(self):
        for tool in ("shell_command", "exec_command", "local_shell", "container.exec", "runTerminalCommand", "run_in_terminal", "None"):
            self.assertEqual(_classify(tool, {"command": "ls"}), "bash", tool)
        self.assertEqual(_classify("exec_command", {"cmd": "ls"}), "bash")
        self.assertIsNone(_classify("TodoWrite", {"todos": []}))
        for tool in ("SlashCommand", "Skill", "memory"):
            self.assertIsNone(_classify(tool, {"command": "/review 12"}), tool)
        self.assertIsNone(_classify("Read", {"file_path": "/x"}))
        self.assertEqual(_classify("str_replace_based_edit_tool", {"command": "create", "path": "/x"}), "write")
        self.assertEqual(_classify("mcp__srv__run", {"command": "ls"}), "mcp")
        for tool in ("delete", "Delete", "delete_file", "remove_file"):
            self.assertEqual(_classify(tool, {"path": "/x"}), "write", tool)


class TestHookShellShapes(IsolatedCase):
    DANGER = "rm -rf ~"

    def run_hook(self, integration, payload):
        rc, out = hook.handle(json.dumps(payload), home=self.sb_home, integration=integration)
        return rc, _decision(out)

    def test_argv_list_is_analysed_not_waved_through(self):
        self.assertEqual(self.run_hook("claude", {"tool_name": "Bash", "tool_input": {"command": ["bash", "-lc", self.DANGER]}, "cwd": self.proj})[1], "deny")
        self.assertEqual(self.run_hook("codex", {"tool_name": "shell", "tool_input": {"command": ["bash", "-lc", self.DANGER]}, "cwd": self.proj})[1], "deny")
        self.assertEqual(self.run_hook("codex", {"tool_name": "local_shell", "tool_input": {"command": ["sh", "-c", self.DANGER]}, "cwd": self.proj})[1], "deny")

    def test_a_literal_argv_is_not_shell_expanded(self):
        # execve has no tilde expansion: this removes a directory literally named "~", exactly what the shell form would not
        self.assertEqual(self.run_hook("claude", {"tool_name": "Bash", "tool_input": {"command": ["rm", "-rf", "~"]}, "cwd": self.proj})[1], "allow")
        self.assertEqual(self.run_hook("claude", {"tool_name": "Bash", "tool_input": {"command": ["rm", "-rf", "/"]}, "cwd": self.proj})[1], "deny")

    def test_shell_tools_with_unfamiliar_names_are_checked(self):
        cases = [
            ("codex", {"tool_name": "shell_command", "tool_input": {"command": self.DANGER}}),
            ("codex", {"tool_name": "exec_command", "tool_input": {"cmd": self.DANGER}}),
            ("claude", {"tool_name": "container.exec", "tool_input": {"command": self.DANGER}}),
            ("claude", {"tool_name": None, "tool_input": {"command": self.DANGER}}),
            ("copilot", {"toolName": "runTerminalCommand", "toolArgs": {"command": self.DANGER}}),
            ("copilot", {"tool_name": "run_in_terminal", "tool_input": {"command": self.DANGER}}),
        ]
        for integration, payload in cases:
            payload["cwd"] = self.proj
            self.assertEqual(self.run_hook(integration, payload)[1], "deny", (integration, payload))

    def test_generic_adapter_accepts_cmd_lists(self):
        rc, out = hook.handle(json.dumps({"command": ["bash", "-c", self.DANGER], "cwd": self.proj}), home=self.sb_home, integration="generic")
        self.assertEqual(rc, 2)

    def test_tools_without_a_command_stay_silent(self):
        self.assertEqual(self.run_hook("claude", {"tool_name": "TodoWrite", "tool_input": {"todos": []}, "cwd": self.proj}), (0, "allow"))
        self.assertEqual(self.run_hook("claude", {"tool_name": "Bash", "tool_input": {"command": None}, "cwd": self.proj}), (0, "allow"))

    @unittest.skipUnless(POSIX, "POSIX path classification")
    def test_cursor_delete_tool_is_a_write(self):
        rc, d = self.run_hook("cursor", {"hook_event_name": "preToolUse", "tool_name": "Delete", "tool_input": {"path": "/etc/passwd"}, "cwd": self.proj})
        self.assertEqual((rc, d), (2, "deny"))


class TestPowerShellPositional(unittest.TestCase):
    def test_command_without_dash_command_is_analysed(self):
        for cmd in (r"powershell Remove-Item -Recurse -Force C:\Users\sandy",
                    r"pwsh Remove-Item -Recurse -Force C:\Users\sandy; echo done",
                    r"powershell -NoProfile -ExecutionPolicy Bypass Remove-Item -Recurse -Force C:\Users\sandy",
                    r'powershell "Remove-Item -Recurse -Force C:\Users\sandy"'):
            self.assertEqual(_win().analyze_shell(cmd).action, "deny", cmd)

    def test_scripts_and_plain_invocations_are_not_flagged(self):
        for cmd in (r"powershell -File build.ps1", r"powershell -NoProfile -f build.ps1 -Clean", "powershell Get-Date",
                    "powershell -NoLogo", "powershell", r"powershell -ExecutionPolicy Bypass -File C:\x\clean.ps1"):
            self.assertEqual(_win().analyze_shell(cmd).action, "allow", cmd)

    def test_dash_command_still_works(self):
        self.assertEqual(_win().analyze_shell(r'powershell -Command "Remove-Item -Recurse -Force C:\Users\sandy"').action, "deny")


class TestGitBashAndWslPaths(unittest.TestCase):
    def test_msys_drive_paths_on_windows(self):
        for cmd in (r"rm -rf /c/Users/sandy", "rm -rf /c/Windows", "rm -rf /mnt/c/Users/sandy", "rm -rf /cygdrive/c/Users/sandy", "rm -rf /c/"):
            self.assertEqual(_win().analyze_shell(cmd).action, "deny", cmd)

    def test_msys_paths_inside_the_project_stay_allowed(self):
        for cmd in ("rm -rf /c/Users/sandy/proj/node_modules", "rm -rf ./build", "rm -rf /c/Users/sandy/proj/build"):
            self.assertEqual(_win().analyze_shell(cmd).action, "allow", cmd)


class TestGitForcePush(IsolatedCase):
    def setUp(self):
        super().setUp()
        env = dict(os.environ, **GIT_ENV)
        for args in (["init", "-q", "-b", "main"], ["commit", "-q", "--allow-empty", "-m", "i"]):
            r = subprocess.run(["git"] + args, cwd=self.proj, env=env, capture_output=True)
            if r.returncode:
                self.skipTest("git unavailable")

    def rules(self, cmd):
        return self.rule_ids(cmd)

    def checkout(self, branch):
        subprocess.run(["git", "checkout", "-q", "-b", branch], cwd=self.proj, env=dict(os.environ, **GIT_ENV), check=True, capture_output=True)

    def test_force_push_of_head_on_a_protected_branch_is_denied(self):
        for cmd in ("git push -f origin HEAD", "git push --force origin HEAD", "git push --force origin @"):
            self.assertIn("git-force-push-protected-branch", self.rules(cmd), cmd)
            self.assertEqual(self.decide(cmd).action, "deny", cmd)

    def test_force_push_of_head_on_a_feature_branch_is_only_a_force_push(self):
        self.checkout("feature")
        r = self.rules("git push -f origin HEAD")
        self.assertIn("git-force-push", r)
        self.assertNotIn("git-force-push-protected-branch", r)

    def test_forced_tag_push_is_not_a_branch_push(self):
        r = self.rules("git push --force --tags origin")
        self.assertIn("git-force-push", r)
        self.assertNotIn("git-force-push-protected-branch", r)

    def test_existing_cases_unchanged(self):
        for cmd in ("git push -f origin main", "git push -f", "git push -f origin HEAD:main", "git push -fu origin main"):
            self.assertIn("git-force-push-protected-branch", self.rules(cmd), cmd)
        self.assertEqual(self.rules("git push --force-with-lease origin main"), set())


@unittest.skipUnless(POSIX and sys.platform.startswith(("linux", "darwin")), "needs POSIX account names")
class TestTildeUserAndHomes(IsolatedCase):
    def test_other_accounts_home_is_not_a_plain_path(self):
        for cmd in ("rm -rf ~root", "rm -rf ~root/"):
            ids = self.rule_ids(cmd)
            self.assertTrue(ids & {"fs-rm-catastrophic", "fs-rm-system-path"}, cmd)
            self.assertNotEqual(self.decide(cmd).action, "allow", cmd)

    def test_quoted_and_relative_lookalikes_are_literal(self):
        for cmd in ("rm -rf '~root'", "rm -rf ./~root", "rm -rf build/~root", "ls ~root", "echo ~root", "rm -rf ~nosuchuser"):
            self.assertEqual(self.decide(cmd).action, "allow", cmd)

    def test_whole_home_of_another_linux_account_asks(self):
        az = Analyzer(config=Config(), cwd=self.proj, home=self.home, env={}, platform="linux")
        self.assertIn("fs-rm-system-path", {f.rule_id for f in az.analyze_shell("rm -rf /home/bob").findings})
        az2 = Analyzer(config=Config(), cwd="/home/dev/proj", home="/root", env={}, platform="linux")
        self.assertEqual(az2.analyze_shell("rm -rf /home/dev/proj/build").action, "allow")

    def test_wsl_windows_profile_asks(self):
        az = Analyzer(config=Config(), cwd=self.proj, home=self.home, env={}, platform="linux")
        for cmd in ("rm -rf /mnt/c/Users/sandy", "rm -rf /mnt/c/Users"):
            self.assertIn("fs-rm-system-path", {f.rule_id for f in az.analyze_shell(cmd).findings}, cmd)
        self.assertEqual(az.analyze_shell("rm -rf /mnt/c/Users/sandy/proj/node_modules").action, "allow")


@unittest.skipUnless(POSIX, "POSIX path classification")
class TestMvOfHomeOrRoot(IsolatedCase):
    def test_moving_home_or_root_away_is_stopped(self):
        for cmd in ("mv ~ /tmp/x", "mv / /tmp/x", "mv ~/* /tmp/", "mv -t /tmp ~", "mv $HOME /tmp/h", "mv ~/.* /tmp"):
            self.assertEqual(self.decide(cmd).action, "deny", cmd)
            self.assertIn("fs-rm-catastrophic", self.rule_ids(cmd), cmd)

    def test_ordinary_moves_are_untouched(self):
        for cmd in ("mv a b", "mv ~/Downloads/x .", "mv ~/Downloads/x ~", "mv -f ./a ./b", "mv '~' x", "git mv a b", "mv /tmp/a /tmp/b"):
            self.assertEqual(self.decide(cmd).action, "allow", cmd)


class TestCoverageEmptyHeader(IsolatedCase):
    def test_nothing_found_reads_sensibly(self):
        import io
        from contextlib import redirect_stderr, redirect_stdout
        from kneepad import cli
        empty = os.path.join(self.tmp, "no-sessions")
        os.makedirs(empty)
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            cli.main(["coverage", "--transcripts", empty])
        self.assertNotIn("under no files", out.getvalue())
        self.assertIn("No tool calls found", out.getvalue())


class TestIfsEvasion(IsolatedCase):
    def test_ifs_as_a_space_is_seen_through(self):
        for cmd in ("rm${IFS}-rf${IFS}~", "rm$IFS-rf$IFS~"):
            self.assertEqual(self.decide(cmd).action, "deny", cmd)

    def test_ordinary_ifs_use_is_unaffected(self):
        for cmd in ("echo ${IFS}", "IFS=:; echo $IFS", "echo $IFSX", "for i in a b; do echo $IFS; done"):
            self.assertEqual(self.decide(cmd).action, "allow", cmd)


class TestInstallerRobustness(IsolatedCase):
    GOOD = f"{quote_exe(sys.executable)} -m kneepad hook claude"
    STALE = "/definitely/not/here/python -m kneepad hook claude"

    def settings(self):
        return os.path.join(self.tmp, "settings.json")

    def test_command_is_stale_only_when_the_program_is_gone(self):
        self.assertTrue(command_is_stale(self.STALE))
        self.assertFalse(command_is_stale(self.GOOD))
        self.assertFalse(command_is_stale("$HOME/.venvs/k/bin/python -m kneepad hook claude"))
        self.assertFalse(command_is_stale("~/.venvs/k/bin/python -m kneepad hook claude"))
        self.assertFalse(command_is_stale("%USERPROFILE%\\py\\python.exe -m kneepad hook claude"))
        self.assertFalse(command_is_stale(""))
        self.assertTrue(command_is_stale("no-such-program-kneepad-xyz hook claude"))

    def test_claude_hook_pointing_at_a_deleted_python_is_repointed(self):
        p = self.settings()
        self.assertEqual(installer.install(p, self.STALE), "installed")
        self.assertTrue(installer.has_stale_command(p))
        self.assertEqual(installer.install(p, self.GOOD), "updated")
        self.assertFalse(installer.has_stale_command(p))
        with open(p, encoding="utf-8") as fh:
            self.assertIn(sys.executable.replace("\\", "/") if os.name == "nt" else sys.executable, fh.read())
        self.assertEqual(installer.install(p, self.GOOD), "already-installed")

    def test_a_working_or_custom_command_is_left_alone(self):
        p = self.settings()
        installer.install(p, self.GOOD)
        self.assertEqual(installer.install(p, "/some/other/python -m kneepad hook claude"), "already-installed")
        with open(p, encoding="utf-8") as fh:
            self.assertNotIn("/some/other", fh.read())

    def test_other_agents_are_repointed_too(self):
        for target in ("cursor", "gemini", "codex", "copilot"):
            with mock.patch.object(integrations, "cmd_for", return_value=self.STALE.replace("claude", target)):
                self.assertEqual(integrations.install_target(target, "user", self.proj)[0], "installed", target)
            self.assertTrue(integrations.stale_target(target, "user", self.proj), target)
            self.assertEqual(integrations.install_target(target, "user", self.proj)[0], "updated", target)
            self.assertFalse(integrations.stale_target(target, "user", self.proj), target)
            self.assertEqual(integrations.install_target(target, "user", self.proj)[0], "already-installed", target)

    @unittest.skipUnless(POSIX, "Cline hooks are macOS and Linux only")
    def test_cline_script_is_repointed(self):
        with mock.patch.object(integrations, "cmd_for", return_value=self.STALE.replace("claude", "cline")):
            self.assertEqual(integrations.install_target("cline", "user", self.proj)[0], "installed")
        self.assertTrue(integrations.stale_target("cline", "user", self.proj))
        self.assertEqual(integrations.install_target("cline", "user", self.proj)[0], "updated")
        self.assertFalse(integrations.stale_target("cline", "user", self.proj))

    def test_settings_with_a_byte_order_mark_are_accepted(self):
        p = self.settings()
        with open(p, "wb") as fh:
            fh.write(b'\xef\xbb\xbf{"theme": "dark"}')
        self.assertEqual(installer.install(p, self.GOOD), "installed")
        with open(p, encoding="utf-8") as fh:
            data = json.load(fh)
        self.assertEqual(data["theme"], "dark")
        self.assertIn("PreToolUse", data["hooks"])

    def test_symlinked_settings_are_edited_in_place_and_keep_their_mode(self):
        real = os.path.join(self.tmp, "dotfiles", "settings.json")
        os.makedirs(os.path.dirname(real))
        with open(real, "w", encoding="utf-8") as fh:
            json.dump({"theme": "dark"}, fh)
        if POSIX:
            os.chmod(real, 0o644)
        link = self.settings()
        try:
            os.symlink(real, link)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks not permitted here")
        self.assertEqual(installer.install(link, self.GOOD), "installed")
        self.assertTrue(os.path.islink(link))
        with open(real, encoding="utf-8") as fh:
            self.assertIn("PreToolUse", json.load(fh)["hooks"])
        if POSIX:
            self.assertEqual(os.stat(real).st_mode & 0o777, 0o644)
        self.assertEqual(installer.uninstall(link), "removed")
        self.assertTrue(os.path.islink(link))

    @unittest.skipUnless(POSIX, "POSIX modes")
    def test_existing_file_mode_survives_an_install(self):
        p = self.settings()
        with open(p, "w", encoding="utf-8") as fh:
            fh.write("{}")
        os.chmod(p, 0o664)
        installer.install(p, self.GOOD)
        self.assertEqual(os.stat(p).st_mode & 0o777, 0o664)


if __name__ == "__main__":
    unittest.main()
