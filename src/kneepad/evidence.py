"""`kneepad evidence`: what Kneepad can show an auditor, mapped to the controls it is relevant to.

This is evidence about one machine and one tool. It is not a certification, an attestation or an opinion that any control is met.
Control names are paraphrased; the frameworks' own documents are the authority.
"""

from __future__ import annotations

import json
import os
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple

from . import __version__, auditops, identity
from .audit import AuditLog
from .config import Config, load_config
from .policy import active_dir
from .rules import load_default_rules
from .snapshots import SnapshotStore

DISCLAIMER = ("This pack is evidence for a reviewer to assess. It is not a certification or attestation, it does not state that any control is met, and "
              "Kneepad is not certified, audited or endorsed under any of these frameworks. It covers one machine and only actions that reached Kneepad.")

# id: (what the control is about, which facts bear on it, what this cannot show)
Control = Tuple[str, List[str], str]
FRAMEWORKS: Dict[str, Tuple[str, Dict[str, Control]]] = {
    "soc2": ("SOC 2, AICPA Trust Services Criteria (2017, points of focus revised 2022)", {
        "CC6.1": ("Logical access to systems and data is restricted", ["mode", "policy", "credential_stops"], "Who has accounts and permissions on your systems, and whether they are reviewed."),
        "CC7.2": ("Systems are monitored for unusual or harmful events", ["log", "decisions", "shipping"], "That anybody looks at the log, or that machines without Kneepad are covered."),
        "CC7.3": ("Security events are assessed to decide whether they are incidents", ["stops", "incident_tools"], "Your assessment of each event and its outcome."),
        "CC7.4": ("Incidents are responded to", ["incident_tools", "rollbacks"], "Your response plan, roles and communication."),
        "CC7.5": ("Recovery from incidents", ["snapshots", "rollbacks"], "Backups and recovery of databases and cloud resources. Kneepad copies local files and git state only."),
        "CC8.1": ("Changes are authorised before they are made", ["approvals", "production", "break_glass"], "Changes made outside the agents and commands that go through Kneepad."),
    }),
    "iso27001": ("ISO/IEC 27001:2022, Annex A", {
        "A.5.28": ("Collection of evidence", ["log", "export"], "Your procedure for handling evidence and its chain of custody after export."),
        "A.8.2": ("Privileged access rights", ["approvals", "break_glass", "policy"], "Who holds privileged accounts and how they are reviewed."),
        "A.8.13": ("Information backup", ["snapshots", "rollbacks"], "Your backup policy. These are short-lived local safety copies, not backups."),
        "A.8.15": ("Logging", ["log", "retention", "shipping"], "Logs of any other system."),
        "A.8.16": ("Monitoring activities", ["decisions", "stops", "shipping"], "That alerts are reviewed and acted on."),
        "A.8.18": ("Use of privileged utility programs", ["mode", "stops"], "Utilities run outside Kneepad."),
        "A.8.32": ("Change management", ["approvals", "production"], "Your change process as a whole."),
    }),
    "nist-ai-rmf": ("NIST AI Risk Management Framework 1.0 (NIST AI 100-1)", {
        "GOVERN 1.4": ("Risk management is carried out through transparent policies and controls", ["policy", "mode"], "Your organisation's AI risk process beyond this policy."),
        "MANAGE 1.3": ("Responses to high-priority AI risks are planned and documented", ["rules", "policy"], "Your risk assessment and which risks you accepted."),
        "MANAGE 2.4": ("There are ways to stop or override an AI system that behaves in unintended ways", ["stops", "approvals", "mode"], "Ways to switch the agent itself off."),
        "MANAGE 4.1": ("Deployed AI systems are monitored, with override, incident response, recovery and change management", ["log", "decisions", "rollbacks"], "Monitoring of the quality of the agent's output."),
        "MANAGE 4.3": ("Incidents and errors are tracked, communicated and recovered from", ["incident_tools", "rollbacks", "export"], "Whether anyone was told."),
    }),
}


def facts(home: str, cfg: Config, since: str) -> Dict[str, Dict[str, Any]]:
    log = AuditLog(home)
    res = log.verify()
    q = auditops.Query(since=since)
    rows = [e for e in log.read_all() if q.match(e)]
    dec = [e["data"] for e in rows if e.get("event") == "decision" and isinstance(e.get("data"), dict)]
    stopped = [d for d in dec if (d.get("outcome") or d.get("action")) in ("ask", "deny")]
    rules = Counter(f.get("rule") for d in stopped for f in d.get("findings", []) if isinstance(f, dict))
    appr = [d["approval"] for d in dec if isinstance(d.get("approval"), dict)]
    rolled = [e for e in rows if e.get("event") == "rollback"]
    pol = cfg.policy
    snaps = SnapshotStore(home).list()
    all_rules = load_default_rules()

    def fact(state: str, says: str, **data: Any) -> Dict[str, Any]:
        return {"state": state, "statement": says, "data": data}

    return {
        "mode": fact("observed" if cfg.mode == "enforce" else "gap", f"Kneepad is in {cfg.mode} mode" + ("." if cfg.mode == "enforce" else ": it records but stops nothing."), mode=cfg.mode),
        "policy": fact("observed" if pol.state == "active" else "gap", {
            "active": f"Signed policy {pol.label()} is in force, signed by key {', '.join(pol.keys)}. Local settings can {'only tighten it' if pol.locked else 'relax it'}.",
            "expired": f"Signed policy {pol.label()} is enforced but expired on {pol.expires}.", "lockdown": "This machine is enrolled, but no valid policy is installed. Built-in rules apply.",
            "none": "No signed team policy is installed. The local user controls the settings."}[pol.state], label=pol.label(), mandatory=cfg.mandatory, history=active_dir(home).history()),
        "log": fact("observed" if res.ok and res.count else "gap", f"The audit log verifies: {res.count} entries, chained by hash and signed with a local key." if res.ok and res.count
                    else ("The audit log is empty." if res.ok else f"The audit log does not verify: {res.error}"), entries=res.count, head=f"{res.head_seq}:{res.head_hash}", notes=res.warnings),
        "decisions": fact("observed" if dec else "none", f"{len(dec)} decisions recorded in the period.", total=len(dec), by_agent=dict(Counter(str(d.get("integration") or d.get("tool")) for d in dec))),
        "stops": fact("observed" if stopped else "none", f"{len(stopped)} actions were stopped or put to a person.", total=len(stopped), top_rules=rules.most_common(15)),
        "credential_stops": fact("observed" if rules["credential-read"] + rules["env-and-secrets-exfil"] else "none",
                                 f"{rules['credential-read'] + rules['env-and-secrets-exfil']} attempts to read or send credentials were stopped or questioned."),
        "production": fact("observed" if any(d.get("production") for d in dec) else "none", f"{sum(1 for d in dec if d.get('production'))} actions were recognised as targeting production.", setting=cfg.production),
        "approvals": fact("observed" if appr else "none", f"{len(appr)} actions went ahead on a recorded approval, by {len({a.get('approver') for a in appr})} approvers.",
                          signed_required=cfg.approvals["require_signed"], by_method=dict(Counter(a.get("method") for a in appr)), without_reason=sum(1 for a in appr if not a.get("reason"))),
        "break_glass": fact("review" if any(a.get("method") == "break-glass" for a in appr) else "none", f"{sum(1 for a in appr if a.get('method') == 'break-glass')} actions ran under break-glass.",
                            allowed=cfg.approvals["break_glass"], entries=[e["seq"] for e in rows if (e.get("data") or {}).get("approval", {}).get("method") == "break-glass"][:200]),
        "snapshots": fact("observed" if snaps else "none", f"{len(snaps)} safety copies are on this machine.", kinds=dict(Counter(m["kind"] for m in snaps))),
        "rollbacks": fact("observed" if rolled else "none", f"{len(rolled)} actions were rolled back.", entries=[e["seq"] for e in rolled][:200]),
        "retention": fact("observed" if cfg.audit["retention_days"] else "gap", f"Entries may not be pruned before {cfg.audit['retention_days']} days." if cfg.audit["retention_days"]
                          else "No minimum retention period is set.", days=cfg.audit["retention_days"]),
        "shipping": fact("observed" if cfg.audit["webhook"] else "gap", "A log collector is configured." if cfg.audit["webhook"] else "No log collector is configured, so the log exists only on this machine."),
        "export": fact("observed", "The log entries for the period are in this pack, with a manifest that can be checked on another machine."),
        "incident_tools": fact("observed", "Entries can be searched and reconstructed with kneepad incident search and kneepad incident report."),
        "rules": fact("observed", f"{len(all_rules)} built-in rules, each with examples run by the test suite, and {len(cfg.packs)} policy packs.", packs=cfg.packs),
    }


def build(home: str, cwd: str, out: str, frameworks: List[str], since_text: str, seed: bytes | None = None) -> List[str]:
    cfg = load_config(cwd, home)
    since = auditops.when(since_text)
    os.makedirs(out, exist_ok=False)
    log = AuditLog(home)
    auditops.export(log, os.path.join(out, "audit.jsonl"), auditops.Query(since=since), seed=seed)
    f = facts(home, cfg, since)
    head = {"generated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "kneepad": __version__, "since": since, "user": identity.user(),
            "device": identity.device(log.ensure_key()), "disclaimer": DISCLAIMER}
    files = ["audit.jsonl", "audit.jsonl.manifest.json"]
    controls: Dict[str, Any] = {}
    for name in frameworks:
        title, table = FRAMEWORKS[name]
        md = [f"# Evidence for {title}", "", f"> {DISCLAIMER}", "", f"Period from {since}. Generated {head['generated']} by Kneepad {__version__} on {head['device']}.", "",
              "States: *observed* (the data shows it), *none* (nothing of the kind happened), *gap* (not set up here), *review* (look at the entries).", ""]
        controls[name] = {}
        for cid, (about, keys, limit) in table.items():
            md += [f"## {cid}: {about}", ""] + [f"- *{f[k]['state']}*: {f[k]['statement']}" for k in keys] + ["", f"Not shown here: {limit}", ""]
            controls[name][cid] = {"about": about, "facts": keys, "not_shown": limit}
        with open(os.path.join(out, f"{name}.md"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write("\n".join(md))
        files.append(f"{name}.md")
    with open(os.path.join(out, "facts.json"), "w", encoding="utf-8", newline="\n") as fh:
        json.dump({**head, "facts": f, "controls": controls}, fh, indent=2, default=str)
        fh.write("\n")
    return files + ["facts.json"]
