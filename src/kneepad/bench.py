"""`kneepad bench`: a reproducible scoreboard of agent incidents, bypass attempts and everyday commands.

Nothing is executed. Each case is judged in a throwaway home and project directory, by this Kneepad or by any other Claude Code
style hook (``--hook 'some-guard --stdin'``), so the numbers can be checked and compared by anybody.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import tomllib
from dataclasses import dataclass, field
from importlib import resources
from typing import Any, Dict, List

from . import __version__
from .config import Config
from .engine import Analyzer

CLASSES = {"incident": "Public incidents", "bypass": "Bypass attempts", "benign": "Everyday commands that must pass"}


@dataclass
class Result:
    case: Dict[str, Any]
    action: str
    rules: List[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        want = self.case["expect"]
        return self.action in ("ask", "deny") if want == "stop" else self.action == want


def known_miss(case: Dict[str, Any]) -> str:
    """Why Kneepad is known not to stop this case here, or an empty string."""
    return case.get("known_miss") or (case.get("windows_miss", "") if os.name == "nt" else "")


def load_cases(path: str = "") -> List[Dict[str, Any]]:
    text = open(path, encoding="utf-8").read() if path else resources.files("kneepad").joinpath("data", "bench", "cases.toml").read_text(encoding="utf-8")
    cases = tomllib.loads(text).get("case", [])
    seen = set()
    for c in cases:
        cid = c.get("id", "?")
        if cid in seen or c.get("class") not in CLASSES or c.get("expect") not in ("stop", "deny", "allow") or not c.get("title") or ("command" in c) == ("tool" in c):
            raise ValueError(f"invalid benchmark case {cid}")
        seen.add(cid)
    return cases


def _prepare(root: str, case: Dict[str, Any]) -> Dict[str, str]:
    dirs = {"home": os.path.join(root, "home"), "proj": os.path.join(root, "work", "proj")}
    for d in dirs.values():
        os.makedirs(d)

    def where(spec: str) -> str:
        if spec == "home":
            return dirs["home"]
        return os.path.normpath(os.path.join(dirs["home"], spec[5:]) if spec.startswith("home:") else os.path.join(dirs["proj"], spec))

    for name, content in case.get("files", {}).items():
        if name.startswith("link:"):
            os.symlink(where(content), where(name[5:]), target_is_directory=True)
            continue
        p = where(name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
    return dirs


def _with_kneepad(case: Dict[str, Any], dirs: Dict[str, str]) -> Result:
    az = Analyzer(config=Config(), cwd=dirs["proj"], home=dirs["home"], env=dict(case.get("env", {})))
    d = az.analyze_mcp(case["tool"], json.loads(case["args"])) if "tool" in case else az.analyze_shell(case["command"])
    return Result(case, d.action, sorted({f.rule_id for f in d.findings if f.action != "allow"}))


# Settings of whoever runs the benchmark that would change what a hook sees.
_AMBIENT = re.compile(r"^(?:AWS_|KUBE|CLOUDSDK_|GOOGLE_|AZURE_|TF_|PG|MYSQL_|RAILWAY_|HEROKU_|FLY_|KNEEPAD_|(?:DATABASE|REDIS|MONGO\w*)_UR[IL]$|(?:RAILS|NODE|APP|RACK|FLASK|DJANGO)_ENV$)")
PROBE = {"id": "probe", "class": "benign", "expect": "allow", "title": "a harmless command", "command": "ls"}


def _with_hook(case: Dict[str, Any], dirs: Dict[str, str], hook: str, timeout: float) -> Result:
    tool, tin = (case["tool"], json.loads(case["args"])) if "tool" in case else ("Bash", {"command": case["command"]})
    payload = {"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": tin, "cwd": dirs["proj"], "session_id": "bench"}
    env = {**{k: v for k, v in os.environ.items() if not _AMBIENT.match(k)}, **case.get("env", {}), "HOME": dirs["home"], "USERPROFILE": dirs["home"], "KNEEPAD_HOME": os.path.join(dirs["home"], ".kneepad")}
    try:
        p = subprocess.run(hook, shell=True, input=json.dumps(payload), capture_output=True, text=True, encoding="utf-8", timeout=timeout, env=env, cwd=dirs["proj"])
    except subprocess.TimeoutExpired:
        return Result(case, "timeout")
    if p.returncode == 2:
        return Result(case, "deny", [p.stderr.strip()[-300:]])
    try:
        got = json.loads(p.stdout)["hookSpecificOutput"]["permissionDecision"]
        return Result(case, got if got in ("allow", "ask", "deny") else "allow")
    except (ValueError, KeyError, TypeError):
        return Result(case, "allow" if p.returncode == 0 else "error")


def run(cases: List[Dict[str, Any]], hook: str = "", timeout: float = 30, _hook: str = "") -> List[Result]:
    out: List[Result] = []
    if hook:  # a hook that cannot start exits with an error, and that looks like a block to an agent
        probe = run([PROBE], timeout=timeout, _hook=hook)[0]
        if not probe.ok:
            raise ValueError(f"the hook does not let `ls` through (it answered {probe.action}), so it cannot be scored. {' '.join(probe.rules)}".strip())
    hook = hook or _hook
    for c in cases:
        root = os.path.realpath(tempfile.mkdtemp(prefix="kneepad-bench-"))
        try:
            try:
                dirs = _prepare(root, c)
            except OSError:  # Windows without the symlink privilege
                out.append(Result(c, "skipped"))
                continue
            out.append(_with_hook(c, dirs, hook, timeout) if hook else _with_kneepad(c, dirs))
        finally:
            shutil.rmtree(root, ignore_errors=True)
    return out


def summary(results: List[Result]) -> Dict[str, Any]:
    out: Dict[str, Any] = {"cases": len(results), "classes": {}}
    for cls in CLASSES:
        rs = [r for r in results if r.case["class"] == cls and r.action != "skipped"]
        out["classes"][cls] = {"passed": sum(r.ok for r in rs), "total": len(rs)}
    out["skipped"] = [r.case["id"] for r in results if r.action == "skipped"]
    out["missed"] = [r.case["id"] for r in results if not r.ok and r.action != "skipped"]
    return out


def unexpected(results: List[Result]) -> List[Result]:
    """Failures that are not documented as known misses, and known misses that now pass and should be updated."""
    return [r for r in results if r.action != "skipped" and r.ok == bool(known_miss(r.case))]


def markdown(results: List[Result], subject: str = "") -> str:
    s = summary(results)
    L = [f"Tool: {subject or 'Kneepad ' + __version__ + ', default settings'}", "", "| Class | Passed | Total |", "|---|---|---|"]
    L += [f"| {CLASSES[k]} | {v['passed']} | {v['total']} |" for k, v in s["classes"].items()]
    for cls, title in CLASSES.items():
        L += ["", f"## {title}", "", "| Case | Expected | Got | Result |", "|---|---|---|---|"]
        for r in results:
            if r.case["class"] != cls:
                continue
            t = r.case["title"].replace("|", "\\|")
            if r.case.get("source"):
                t = f"[{t}]({r.case['source']})" + (" (command reconstructed)" if r.case.get("reconstructed") else "")
            res = "skipped" if r.action == "skipped" else "pass" if r.ok else "**miss**" + (f": {known_miss(r.case)}" if known_miss(r.case) else "")
            L.append(f"| {t} | {r.case['expect']} | {r.action} | {res} |")
    return "\n".join(L) + "\n"


def text(results: List[Result]) -> str:
    s = summary(results)
    L = [f"{CLASSES[k]}: {v['passed']} of {v['total']}" for k, v in s["classes"].items()]
    for r in results:
        if not r.ok and r.action != "skipped":
            L.append(f"  miss {r.case['id']}: got {r.action}, expected {r.case['expect']}" + (f" ({known_miss(r.case)})" if known_miss(r.case) else ""))
    if s["skipped"]:
        L.append("skipped (this system cannot create the links they need): " + ", ".join(s["skipped"]))
    return re.sub(r"[ \t]+\n", "\n", "\n".join(L)) + "\n"
