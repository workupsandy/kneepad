"""Small shared helpers: paths, time, redaction."""

from __future__ import annotations

import os
import re
import shlex
import shutil
import sys
from datetime import datetime, timezone


def kneepad_home() -> str:
    """Directory holding the key, audit log, snapshots and user config."""
    return os.environ.get("KNEEPAD_HOME") or os.path.join(os.path.expanduser("~"), ".kneepad")


def user_home() -> str:
    return os.path.expanduser("~")


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def is_windows() -> bool:
    return sys.platform == "win32"


def ensure_private_dir(path: str) -> None:
    existed = os.path.isdir(path)
    os.makedirs(path, mode=0o700, exist_ok=True)
    if is_windows():
        # POSIX mode bits mean nothing on NTFS. Under the user profile the inherited ACL is already private; elsewhere it may
        # grant Users or Everyone access, so check once, when the directory is created (icacls is too slow for every hook call).
        if not existed:
            from . import winacl
            winacl.tighten_if_exposed(path, True)
        return
    try:  # a directory we did not create may be too open; tighten it if we own it
        st = os.stat(path)
        if st.st_uid == os.getuid() and (st.st_mode & 0o077):
            os.chmod(path, 0o700)
    except OSError:
        pass


def quote_exe(path: str, windows: "bool | None" = None) -> str:
    """Quote an executable path for a hook command line.

    On Windows hook commands are run by cmd.exe, PowerShell or Git Bash depending on the agent, so the
    one form that works in all three is forward slashes inside double quotes when quoting is needed.
    """
    win = is_windows() if windows is None else windows
    if not win:
        return shlex.quote(path)
    p = path.replace("\\", "/")
    return f'"{p}"' if re.search(r"[\s&()^%!;,\[\]{}=+~`$]", p) else p


# Best-effort secret redaction for anything written to the audit log.
_REDACTIONS = [
    (
        re.compile(
            r"(?i)\b([A-Za-z0-9_.-]*(?:password|passwd|secret|token|api[_-]?key|apikey|access[_-]?key))"
            r"\b(\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|\S+)"
        ),
        r"\1\2[REDACTED]",
    ),
    (re.compile(r"(?i)(--(?:password|token|secret|api-key)\s+)(\S+)"), r"\1[REDACTED]"),
    (re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}"), r"\1 [REDACTED]"),
    (re.compile(r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)"), "[REDACTED-PRIVATE-KEY]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"), "[REDACTED-JWT]"),
    (re.compile(r"\b(?:sk|rk|pk|whsec)_(?:live_|test_)?[A-Za-z0-9]{16,}\b"), "[REDACTED-STRIPE-KEY]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{30,}"), "[REDACTED-GOOGLE-KEY]"),
    (re.compile(r"\b(?:npm_|hf_|glpat-|dop_v1_|shpat_|pypi-|github_pat_|sbp_|vcp_|SG\.|kpa1\.)[A-Za-z0-9._-]{16,}"), "[REDACTED-TOKEN]"),
    (re.compile(r"(?i)(\b(?:mysql|mysqldump|mariadb|mysqladmin)\b[^|;&\n]*?\s-p)(?!\s|assword)(\"[^\"]*\"|'[^']*'|\S+)"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(\s(?:-u|--user|--proxy-user)[ =]?[\"']?[^\s:\"']+:)([^\s\"']+)"), r"\1[REDACTED]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED-AWS-KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "[REDACTED-GITHUB-TOKEN]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), "[REDACTED-API-KEY]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "[REDACTED-SLACK-TOKEN]"),
    (re.compile(r"(://[^/\s:@]+:)[^/\s@]+(@)"), r"\1[REDACTED]\2"),
]


_SECRET_KEY = re.compile(r"(?i)(?:password|passwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|credential|authorization|cookie)")


def _secret_values() -> list:
    """Values of secret-named environment variables, longest first, so a command that has one typed out is still redacted."""
    vals = {v for k, v in os.environ.items() if len(v) >= 8 and _SECRET_KEY.search(k) and not v.startswith(("/", "~")) and not v.isdigit()
            and v.lower() not in ("disabled", "required", "optional")}
    return sorted(vals, key=len, reverse=True)


def redact_data(obj, depth: int = 0):
    """A copy of JSON data with the values under secret-looking keys replaced."""
    if depth > 40:
        return "[TOO-DEEP]"
    if isinstance(obj, dict):
        return {str(k): "[REDACTED]" if _SECRET_KEY.search(str(k)) and isinstance(v, (str, int)) and v else redact_data(v, depth + 1) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [redact_data(v, depth + 1) for v in obj]
    return obj


def printable(text: str) -> str:
    """Text for a terminal, with control and direction-changing characters shown as escapes.

    What a person approves must be what they see: an agent's command may hold escape codes that hide or rewrite part of it."""
    return "".join(ch if ch.isprintable() else f"\\x{ord(ch):02x}" if ord(ch) < 256 else f"\\u{ord(ch):04x}" for ch in text)


_REDACT_SLACK = 512  # look this far past the limit so a secret that straddles it is seen whole before the cut


def redact(text: str, limit: int = 4096) -> str:
    """Redact obvious secrets and truncate. Best effort, not a guarantee.

    Redaction runs before truncation. Cutting first could split a token below the length its pattern needs
    (``ghp_`` plus 20 characters), which left a readable prefix of the secret in the audit log. Only a bounded
    window past the limit is scanned, so a huge input cannot make this slow."""
    window = text if len(text) <= limit + _REDACT_SLACK else text[: limit + _REDACT_SLACK]
    for pat, repl in _REDACTIONS:
        window = pat.sub(repl, window)
    for v in _secret_values():
        if v in window:
            window = window.replace(v, "[REDACTED-ENV-VALUE]")
    if len(text) <= limit:
        return window
    return window[:limit] + "...[truncated]"


_OURS_RE = re.compile(r"""(?:(?:^|[\s"'/\\&])kneepad(?:\.exe)?|-m\s+kneepad)["']?\s+hook\s+[a-z]+\b""", re.I)


def command_is_stale(cmd: str) -> bool:
    """True when the program a hook command starts no longer exists (a deleted virtualenv, an upgraded Python, a moved install).

    A command that names its program through a variable or ~ cannot be judged here and is never called stale."""
    try:
        parts = shlex.split(cmd, posix=not is_windows())
    except ValueError:
        return False
    if not parts:
        return False
    exe = parts[0].strip('"').strip("'")
    if not exe or exe.startswith("~") or "$" in exe or "%" in exe:
        return False
    if os.path.isabs(exe) or "/" in exe or "\\" in exe:
        return not os.path.isfile(exe)
    return shutil.which(exe) is None


def is_kneepad_hook_command(cmd: str) -> bool:
    """True only for a command that runs Kneepad's own hook (`kneepad hook X` or `python -m kneepad hook X`).

    A user's unrelated command that merely contains the words "kneepad" and "hook" is not ours and must never be
    removed by `uninstall`.
    """
    return _OURS_RE.search(cmd) is not None
