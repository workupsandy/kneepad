"""Claude Code PreToolUse hook.

Contract (verified against the Claude Code hooks documentation):
* stdin: a JSON object with ``tool_name``, ``tool_input``, ``cwd``, ``hook_event_name``...
* to block:  print {"hookSpecificOutput": {"hookEventName": "PreToolUse",
  "permissionDecision": "deny", "permissionDecisionReason": "..."}} and exit 0.
* to ask the user: same shape with "ask".
* to stay out of the way: print NOTHING and exit 0.

Kneepad never prints "allow". An "allow" from a hook skips Claude Code's own
permission prompts, which would silently approve commands the user would
otherwise have been asked about. Silence means "no opinion", and the normal
permission flow continues.

Failure mode: if anything inside Kneepad breaks, it answers "ask" rather than
staying silent, so a bug can never quietly turn into an allow.
"""

from __future__ import annotations

import json
import os
from typing import Optional, Tuple

from .adapters import Adapter, command_text, get_adapter
from .audit import AuditLog
from .config import load_config
from .coverage import ledger_enabled, record_seen
from .engine import Analyzer
from .guard import Caller, decide, mcp_exact
from .util import redact, kneepad_home

MAX_STDIN = 8_000_000


def handle(stdin_text: str, home: Optional[str] = None, integration: str = "claude") -> Tuple[int, str]:
    """Process one hook invocation. Returns (exit_code, stdout_text)."""
    home = home or kneepad_home()
    ad: Adapter = get_adapter(integration)
    audit = AuditLog(home)

    def out(action: str, reason: str) -> Tuple[int, str]:
        return ad.render(action, reason)

    recorded = False
    parsed = None
    payload: dict = {}

    def note_seen() -> None:
        # One short line per call that reached the hook (tool name, session, call id; never a command), written before the
        # call is analysed so even a crash below leaves proof that the hook ran. `kneepad coverage` reads it.
        nonlocal recorded
        if recorded or parsed is None:
            return
        recorded = True
        tp = payload.get("transcript_path")
        record_seen(home, integration, parsed.session, parsed.use_id, parsed.tool, parsed.kind, tp if isinstance(tp, str) else "")

    try:
        if len(stdin_text) > MAX_STDIN:
            return out("ask", "Kneepad: the tool input is too large to analyse. Confirm manually.")
        try:
            payload = json.loads(stdin_text.lstrip("\ufeff"))
        except ValueError:
            return out("ask", "Kneepad could not parse the hook input, so it could not check this action. Confirm manually.")
        if not isinstance(payload, dict):
            return out("ask", "Kneepad received unexpected hook input. Confirm manually.")
        if not ad.event_ok(payload):
            return 0, ""
        parsed = ad.parse(payload)
        cwd = parsed.cwd
        if not cwd or not os.path.isdir(cwd):
            cwd = os.getcwd()
        cfg = load_config(cwd, home)
        # Recorded even when the tool is not one Kneepad analyses (kind None): the point of the ledger is proof the hook ran,
        # and agents whose matcher is ".*" (Codex, Gemini) send every tool through it.
        if cfg.coverage_ledger and ledger_enabled():
            note_seen()
        if parsed.kind is None:
            return ad.render("allow", "") if ad.requires_explicit_allow else (0, "")
        tin = parsed.tin if isinstance(parsed.tin, dict) else {}
        az = Analyzer(config=cfg, cwd=cwd)
        if parsed.kind == "bash":
            raw_cmd = [tin[k] for k in ("command", "cmd") if k in tin]
            if not raw_cmd or any(v is not None and not isinstance(v, (str, list, tuple)) for v in raw_cmd):
                # A shell call with no readable command cannot be checked;
                # fail to ask rather than silently allow. An explicitly
                # empty/null command runs nothing and stays silent.
                return out("ask", "Kneepad could not read the shell command from the hook input. Confirm manually.")
            text = command_text(tin)
            decision = az.analyze_shell(text)
            tool = "Bash"
        elif parsed.kind == "write":
            path = tin.get("file_path") or tin.get("path") or tin.get("filePath") or tin.get("notebook_path") or tin.get("target_file") or tin.get("filename")
            if not isinstance(path, str) or not path:
                return out("ask", "Kneepad could not read the file path from the hook input. Confirm manually.")
            text = path
            decision = az.analyze_write_path(path)
            tool = parsed.tool or "Write"
        else:
            text = mcp_exact(tin)
            decision = az.analyze_mcp(parsed.tool, tin)
            tool = parsed.tool
        model = payload.get("model")
        got = decide(az, decision, parsed.kind, tool, text, Caller(integration, parsed.session, parsed.use_id, model if isinstance(model, str) else "", ad.supports_ask), home)
        if got.action == "allow":
            # Any safety copy is already made; the action goes on through the agent's own permission flow.
            return ad.render("allow", "") if ad.requires_explicit_allow else (0, "")
        return out(got.action, got.reason)
    except Exception as exc:  # fail to "ask" (or deny where there is no ask), never to silent allow
        if ledger_enabled():
            note_seen()
        try:
            audit.append("error", {"error": type(exc).__name__, "message": redact(str(exc), 300)})
        except Exception:
            pass
        return out("ask", f"Kneepad hit an internal error ({type(exc).__name__}) and could not check this action. Confirm manually.")
