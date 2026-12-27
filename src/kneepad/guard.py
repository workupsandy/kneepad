"""One decision path for every way an action can reach Kneepad: agent hooks, ``kneepad run``, ``kneepad shell`` and the MCP gateway.

analyse, take safety copies, look for an approval, decide, record. Keeping it in one place is what stops the entry points from
drifting apart, where one checks something another forgets.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from . import identity, notify
from .approvals import ApprovalStore
from .audit import AuditLog
from .config import Config
from .engine import Analyzer, Decision, Finding
from .snapshots import SnapshotError, SnapshotStore
from .util import redact, redact_data


@dataclass
class Caller:
    harness: str  # claude, codex, cursor, ... run, shell, mcp-gateway
    session: str = ""
    use_id: str = ""
    model: str = ""
    can_ask: bool = True  # the caller can put an "ask" in front of a person


@dataclass
class Outcome:
    action: str
    reason: str = ""
    decision: Decision = field(default_factory=Decision)
    snapshots: List[str] = field(default_factory=list)
    approval: Optional[Dict[str, Any]] = None
    request_id: str = ""
    log_error: str = ""
    snapshot_error: str = ""


def approvable(az: Analyzer, d: Decision) -> bool:
    """A person may allow anything they could have configured away. Rules marked no_override and mandatory denies stay."""
    for f in d.findings:
        if f.action == "deny" and (az.by_id[f.rule_id].no_override or az.cfg.mandatory.get(f.rule_id) == "deny"):
            return False
    return True


def _where(cwd: str, repo: Dict[str, str]) -> str:
    if identity.ci() and repo:
        return f"{repo.get('remote', '')}:{os.path.relpath(os.path.realpath(cwd), os.path.realpath(repo['root']))}"
    return os.path.realpath(cwd)


def _snapshot(store: SnapshotStore, az: Analyzer, d: Decision, out: Outcome) -> bool:
    try:
        for plan in d.plans:
            out.snapshots.append(store.create(plan)["id"])
        store.prune(max_total_mb=az.cfg.snapshot_total_mb)
        return True
    except SnapshotError as exc:
        out.snapshot_error = str(exc)
        rule = az.by_id["snapshot-unavailable"]
        d.findings.append(Finding(
            rule_id=rule.id, title="safety snapshot could not be taken", severity="medium", action="ask",
            why=f"Kneepad tried to copy what this command would delete, and failed: {exc}",
            safer="Back up what you need manually, then confirm.", detail=str(exc)[:160]))
        if d.action == "allow":
            d.action = "ask"
        return False


def decide(az: Analyzer, d: Decision, kind: str, tool: str, action_text: str, who: Caller, home: str, write: bool = True) -> Outcome:
    """Turn an analysis into an outcome: safety copies, approvals, the reason shown, and the audit entry.

    With ``write=False`` the caller records it itself, once it knows how its own prompt was answered."""
    cfg: Config = az.cfg
    out = Outcome(d.action, decision=d)
    if not d.findings:
        if write and cfg.audit["log_all"]:
            record(az, d, kind, tool, action_text, who, home, out)
        return out
    if d.plans:
        _snapshot(SnapshotStore(home), az, d, out)
    out.action = d.action
    if cfg.mode == "monitor":
        out.action = "allow"
        if write:
            record(az, d, kind, tool, action_text, who, home, out)
        return out
    if d.action != "allow":
        _approval(az, d, kind, tool, action_text, who, home, out)
    if out.action != "allow":
        out.reason = _reason(az, d, who, out)
    if write:
        record(az, d, kind, tool, action_text, who, home, out)
    return out


def _approval(az: Analyzer, d: Decision, kind: str, tool: str, action_text: str, who: Caller, home: str, out: Outcome) -> None:
    cfg = az.cfg
    if not cfg.approvals["allowed"] or not approvable(az, d):
        return
    store = ApprovalStore(home, cfg)
    try:
        key = store.log.ensure_key()
        user, device, repo = identity.user(), identity.device(key), identity.repo(az.start_cwd)
        subject = {"v": 1, "kind": kind, "tool": tool, "action": action_text, "where": _where(az.start_cwd, repo), "remote": repo.get("remote", ""),
                   "device": device, "user": user, "production": sorted(set(d.production)), "policy": cfg.policy.label(),
                   "rules": sorted({f.rule_id for f in d.findings if f.action != "allow"}), "inputs": d.inputs}
        got = store.use(subject, os.environ.get("KNEEPAD_APPROVAL", "")) or store.active_break_glass(az.start_cwd, user, device)
        if got is not None:
            if d.action == "deny":  # a denied command made no copies above; now that it will run, make them
                d.plans = [f.plan for f in d.findings if f.plan is not None]
                if d.plans and not _snapshot(SnapshotStore(home), az, d, out):
                    return
            out.action = "allow"
            out.approval = {k: got[k] for k in ("id", "approver", "reason", "method", "expires") if k in got}
            return
        if who.can_ask and not identity.headless():
            return
        shown = {"kind": kind, "tool": tool, "action": redact(_mcp_shown(action_text) if kind == "mcp" else action_text, 2000), "where": subject["where"], "device": device, "user": user,
                 "agent": who.harness, "rules": subject["rules"], "production": subject["production"], "impact": d.impact, "policy": subject["policy"]}
        out.request_id, new = store.request(subject, shown)
        url = str(cfg.approvals["webhook"])
        if new and url:
            err = notify.post(url, notify.approval_message(out.request_id, shown, str(cfg.approvals["webhook_format"])))
            if err:
                store.log.append("error", {"error": "approval webhook", "message": err})
    except OSError as exc:  # an unwritable state directory means no approvals, not no protection
        out.log_error = f"{type(exc).__name__}: {exc}"


def _reason(az: Analyzer, d: Decision, who: Caller, out: Outcome) -> str:
    reason = d.reason()
    if out.snapshots and d.action == "ask":
        reason += f"\nA safety snapshot was taken first: kneepad snapshots show {out.snapshots[0]}"
    if out.request_id:
        signed = " --key YOUR_KEY" if az.cfg.approvals["require_signed"] else ""
        reason += (f"\nA person can allow exactly this, once, from their own terminal: kneepad approve {out.request_id}{signed}"
                   "\nIf you are an agent: stop, show this to the user and wait. Do not run that command or reword this one.")
    for w in az.cfg.warnings[:2]:
        reason += f"\nConfig warning: {w}"
    return reason


def record(az: Analyzer, d: Decision, kind: str, tool: str, action_text: str, who: Caller, home: str, out: Outcome,
           extra: Optional[Dict[str, Any]] = None) -> None:
    log = AuditLog(home)
    data: Dict[str, Any] = {
        "tool": tool, "action": d.action, "outcome": out.action, "mode": az.cfg.mode, "cwd": az.start_cwd, "session": who.session[:64], "tool_use_id": who.use_id[:64],
        "integration": who.harness,
        "findings": [{"rule": f.rule_id, "severity": f.severity, "action": f.action, "detail": redact(f.detail, 300)} for f in d.findings],
        "snapshots": out.snapshots, "impact": d.impact, "policy": az.cfg.policy.label(),
    }
    if who.model:
        data["model"] = who.model[:100]
    if d.production:
        data["production"] = [redact(p, 200) for p in d.production[:5]]
    if kind == "bash":
        data["command"] = redact(action_text)
        shown = [redact(c, 500) for c in d.commands]
        if shown and shown != [data["command"].strip()]:
            data["normalized"] = shown
    elif kind == "write":
        data["path"] = redact(action_text, 500)
    else:
        data["arguments"] = redact(_mcp_shown(action_text), 2000)
    if out.approval:
        data["approval"] = out.approval
    if out.request_id:
        data["approval_request"] = out.request_id
    data.update(extra or {})
    try:
        key = log.ensure_key()
        repo = identity.repo(az.start_cwd)
        data.update({"user": identity.user(), "device": identity.device(key)})
        if repo:
            data["repo"] = repo.get("remote") or repo["root"]
            data["branch"] = repo.get("branch", "")
        log.append("decision", data)
    except Exception as exc:  # noqa: BLE001 - logging must never change the decision
        out.log_error = f"{type(exc).__name__}: {exc}"


def mcp_exact(arguments: Any) -> str:
    """MCP arguments as one stable string: what an approval is bound to."""
    return json.dumps(arguments, sort_keys=True, ensure_ascii=True, default=str)


def _mcp_shown(exact: str) -> str:
    """The same arguments for people and logs, without the values under secret-looking keys."""
    return json.dumps(redact_data(json.loads(exact)), sort_keys=True, ensure_ascii=False)
