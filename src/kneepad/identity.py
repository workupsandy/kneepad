"""Who, where and on what machine: the context recorded with every decision and bound into every approval.

Everything is read from files and the environment. No subprocess is started: this runs on every risky hook call.
"""

from __future__ import annotations

import hashlib
import os
import re
import socket
from typing import Dict

from .util import redact


def user() -> str:
    try:
        import pwd  # the account, not $USER, which anything can set
        return pwd.getpwuid(os.getuid()).pw_name
    except (ImportError, KeyError, AttributeError, OSError):
        return os.environ.get("USERNAME") or os.environ.get("USER") or "unknown"


def ci() -> Dict[str, str]:
    """The CI job this runs in, or an empty dict. Runners are new machines every time, so the job stands in for the device."""
    e = os.environ
    if e.get("GITHUB_ACTIONS") == "true":
        return {"provider": "github", "repo": e.get("GITHUB_REPOSITORY", ""), "commit": e.get("GITHUB_SHA", ""), "run": e.get("GITHUB_RUN_ID", "")}
    if e.get("GITLAB_CI") == "true":
        return {"provider": "gitlab", "repo": e.get("CI_PROJECT_PATH", ""), "commit": e.get("CI_COMMIT_SHA", ""), "run": e.get("CI_PIPELINE_ID", "")}
    if e.get("BUILDKITE") == "true":
        return {"provider": "buildkite", "repo": redact(e.get("BUILDKITE_REPO", ""), 300), "commit": e.get("BUILDKITE_COMMIT", ""), "run": e.get("BUILDKITE_BUILD_ID", "")}
    return {}


def headless() -> bool:
    """True when nobody is there to answer a prompt."""
    return os.environ.get("KNEEPAD_HEADLESS") == "1" or os.environ.get("CI", "").lower() in ("true", "1") or bool(ci())


def device(key: bytes) -> str:
    """Host name plus a fingerprint of this install's audit key, so two laptops with one name stay apart."""
    job = ci()
    if job:
        return f"ci:{job['provider']}:{job['repo']}@{job['commit']}"
    return f"{socket.gethostname()}#{hashlib.sha256(b'device' + key).hexdigest()[:8]}"


def _read(path: str, limit: int = 200_000) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read(limit)
    except OSError:
        return ""


def repo(cwd: str) -> Dict[str, str]:
    """Root, origin URL (without credentials) and branch of the git repository around ``cwd``, or an empty dict."""
    d = os.path.abspath(cwd)
    while not os.path.lexists(os.path.join(d, ".git")):
        up = os.path.dirname(d)
        if up == d:
            return {}
        d = up
    git = os.path.join(d, ".git")
    if os.path.isfile(git):  # a worktree or submodule: "gitdir: PATH"
        m = re.match(r"gitdir:\s*(.+)", _read(git, 4096))
        git = os.path.normpath(os.path.join(d, m.group(1).strip())) if m else git
    common = _read(os.path.join(git, "commondir"), 4096).strip()
    conf = _read(os.path.join(git, common, "config") if common else os.path.join(git, "config"))
    m = re.search(r'(?ms)^\[remote "origin"\][^\[]*?^\s*url\s*=\s*(\S+)', conf)
    remote = re.sub(r"(://)[^/@\s]*@", r"\1", m.group(1)) if m else ""
    m = re.match(r"ref: refs/heads/(.+)", _read(os.path.join(git, "HEAD"), 4096))
    return {"root": d, "remote": remote, "branch": m.group(1).strip() if m else ""}
