"""Register or remove the Kneepad hook in Claude Code settings, safely."""

from __future__ import annotations

import json
import os
import shutil
import stat
import sys
import tempfile
import time
from typing import List

from .util import command_is_stale, is_kneepad_hook_command, quote_exe

# PowerShell is Claude Code's separate shell tool (Windows, and opt-in elsewhere). Without it in the matcher the hook is never
# called for those commands and nothing is checked. `kneepad coverage` is how you notice a gap like that.
MATCHER = "Bash|PowerShell|Write|Edit|MultiEdit|NotebookEdit|mcp__.*"


class InstallError(Exception):
    pass


def hook_command() -> str:
    exe = shutil.which("kneepad")
    if exe:
        return f"{quote_exe(exe)} hook claude"
    return f"{quote_exe(sys.executable)} -m kneepad hook claude"


def settings_path(scope: str, cwd: str) -> str:
    if scope == "user":
        return os.path.join(os.path.expanduser("~"), ".claude", "settings.json")
    if scope == "project":
        return os.path.join(os.path.abspath(cwd), ".claude", "settings.json")
    raise InstallError(f"unknown scope {scope!r}")


def _is_ours(handler: object) -> bool:
    if not isinstance(handler, dict):
        return False
    cmd = str(handler.get("command", ""))
    return is_kneepad_hook_command(cmd)


_RETRY_SHARING = os.name == "nt"  # Windows refuses to open or replace a file while another process has it open


def _retry_sharing(op):
    """Run ``op`` and, on Windows only, retry for about two seconds when another process holds the file (PermissionError).

    Two parallel `kneepad init` runs read and replace the same settings file; on POSIX that just works, on Windows the loser of
    the race otherwise fails with "Permission denied" (seen on a CI runner)."""
    for attempt in range(40):
        try:
            return op()
        except PermissionError:
            if not _RETRY_SHARING or attempt == 39:
                raise
            time.sleep(0.05)


def _load(path: str) -> dict:
    def _read() -> str:
        with open(path, "r", encoding="utf-8-sig") as fh:  # Notepad and some sync tools add a byte order mark
            return fh.read()

    try:
        text = _retry_sharing(_read)
    except FileNotFoundError:
        return {}
    if not text.strip():
        return {}
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise InstallError(f"{path} is not valid JSON ({exc}); refusing to modify it") from exc
    if not isinstance(data, dict):
        raise InstallError(f"{path} is not a JSON object; refusing to modify it")
    return data


def _write_atomic(path: str, data: dict) -> None:
    path = os.path.realpath(path)  # a settings file that is a symlink (dotfile managers) is edited in place, not replaced by a copy
    d = os.path.dirname(path) or "."
    os.makedirs(d, exist_ok=True)
    try:
        mode = stat.S_IMODE(os.stat(path).st_mode)
    except OSError:
        mode = None
    fd, tmp = tempfile.mkstemp(prefix=".kneepad-", suffix=".tmp", dir=d)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
            fh.write("\n")
        if mode is not None and os.name != "nt":
            os.chmod(tmp, mode)  # keep the permissions the user chose (mkstemp makes the file 0600)
        _retry_sharing(lambda: os.replace(tmp, path))
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _groups(data: dict) -> List[dict]:
    hooks = data.get("hooks")
    if not isinstance(hooks, dict):
        return []
    pre = hooks.get("PreToolUse")
    return [g for g in pre if isinstance(g, dict)] if isinstance(pre, list) else []


def installed_matchers(path: str) -> List[str]:
    """The matcher of every PreToolUse group that runs Kneepad's hook (alone or beside someone else's)."""
    try:
        data = _load(path)
    except InstallError:
        return []
    out: List[str] = []
    for g in _groups(data):
        hooks = g.get("hooks")
        if isinstance(hooks, list) and any(_is_ours(h) for h in hooks):
            out.append(str(g.get("matcher", "")))
    return out


def _refresh_matcher(data: dict) -> bool:
    """Bring the matcher of a Kneepad-only group up to date. A group shared with someone else's hook is never touched."""
    changed = False
    for g in _groups(data):
        hooks = g.get("hooks")
        if isinstance(hooks, list) and hooks and all(_is_ours(h) for h in hooks) and g.get("matcher") != MATCHER:
            g["matcher"] = MATCHER
            changed = True
    return changed


def _refresh_command(data: dict, command: str) -> bool:
    """Point our hook at the current program when the one it names has gone (a deleted virtualenv, an upgraded Python)."""
    changed = False
    for g in _groups(data):
        hooks = g.get("hooks")
        if not isinstance(hooks, list):
            continue
        for h in hooks:
            if _is_ours(h) and command_is_stale(str(h.get("command", ""))) and h.get("command") != command:
                h["command"] = command
                changed = True
    return changed


def has_stale_command(path: str) -> bool:
    try:
        data = _load(path)
    except InstallError:
        return False
    return any(_is_ours(h) and command_is_stale(str(h.get("command", "")))
               for g in _groups(data) if isinstance(g.get("hooks"), list) for h in g["hooks"])


def is_installed(path: str) -> bool:
    try:
        data = _load(path)
    except InstallError:
        return False
    return any(_is_ours(h) for g in _groups(data) for h in (g.get("hooks") or []) if isinstance(g.get("hooks"), list))


def install(path: str, command: str) -> str:
    data = _load(path)
    if is_installed(path):
        refreshed = _refresh_command(data, command)
        if _refresh_matcher(data) or refreshed:  # installed by an older Kneepad whose matcher missed a tool, or whose program moved
            _retry_sharing(lambda: shutil.copy2(path, path + ".kneepad-bak"))
            _write_atomic(path, data)
            return "updated"
        return "already-installed"
    hooks = data.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        raise InstallError(f"'hooks' in {path} is not an object; refusing to modify it")
    pre = hooks.setdefault("PreToolUse", [])
    if not isinstance(pre, list):
        raise InstallError(f"'hooks.PreToolUse' in {path} is not a list; refusing to modify it")
    pre.append({"matcher": MATCHER, "hooks": [{"type": "command", "command": command}]})
    if os.path.exists(path):
        _retry_sharing(lambda: shutil.copy2(path, path + ".kneepad-bak"))
    _write_atomic(path, data)
    return "installed"


def uninstall(path: str) -> str:
    if not os.path.exists(path):
        return "not-installed"
    data = _load(path)
    pre = (data.get("hooks") or {}).get("PreToolUse") if isinstance(data.get("hooks"), dict) else None
    if not isinstance(pre, list):
        return "not-installed"
    changed = False
    new_pre = []
    for g in pre:
        if isinstance(g, dict) and isinstance(g.get("hooks"), list):
            kept = [h for h in g["hooks"] if not _is_ours(h)]
            if len(kept) != len(g["hooks"]):
                changed = True
            if kept:
                g = dict(g)
                g["hooks"] = kept
                new_pre.append(g)
        else:
            new_pre.append(g)
    if not changed:
        return "not-installed"
    shutil.copy2(path, path + ".kneepad-bak")
    data["hooks"]["PreToolUse"] = new_pre
    if not new_pre:
        del data["hooks"]["PreToolUse"]
    if not data["hooks"]:
        del data["hooks"]
    _write_atomic(path, data)
    return "removed"
