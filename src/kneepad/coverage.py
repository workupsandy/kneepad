"""Hook coverage: what did the agent run, and how much of it did Kneepad see?

Every guard for coding agents reports what it blocked. None of the ones surveyed for this feature say what they never
saw, and that is the question that decides whether a guard is protecting anything: a hook that was never wired in, a
matcher that leaves a tool out (Claude Code's separate PowerShell tool, an MCP tool with an odd name), a sub-agent path,
or a plain failure all look exactly like "no findings".

Two records are reconciled here:

* the **ledger** (``$KNEEPAD_HOME/seen.jsonl``): one short line for every tool call that reached the hook, written before
  the call is analysed. It holds the tool name, the session and the call id and never a command or a path;
* the agent's **own transcript** (Claude Code keeps one JSONL file per session under ``~/.claude/projects``): every tool
  call the agent made, whether or not any hook saw it.

Calls in the transcript that are not in the ledger are either on a tool the installed matcher does not cover ("unhooked")
or on a tool it does cover ("blind spot": the hook should have run and did not). Both kinds are then run through the
analyser, so the report says what Kneepad would have said about the calls it never saw.

Honest limits, repeated in docs/THREAT_MODEL.md:

* The ledger is not signed or chained. It exists to find gaps, not to prove anything to a third party; the audit log is the
  evidence. Whatever can write your home directory can edit both.
* Only Claude Code transcripts are read. The layout used (one JSON object per line, ``message.content[]`` items of type
  ``tool_use`` with ``id``, ``name`` and ``input``) comes from Claude Code's session files. A call that was cancelled before
  it ran can look like a blind spot; the report words this as a candidate, not a verdict.
* Retro-analysis judges old commands against the disk as it is now, so a path that has since been deleted looks harmless.
"""

from __future__ import annotations

import json
import os
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple

from .adapters import _classify
from .util import ensure_private_dir, kneepad_home, now_iso, redact

LEDGER_NAME = "seen.jsonl"
MAX_LEDGER_BYTES = 2_000_000
_BIN = getattr(os, "O_BINARY", 0)

# Tool names that read or plan and cannot change anything, so a hook that skips them is not a gap.
INERT_TOOLS = frozenset({
    "read", "glob", "grep", "ls", "webfetch", "websearch", "todowrite", "task", "agent", "exitplanmode", "enterplanmode",
    "askuserquestion", "skill", "slashcommand", "toolsearch", "bashoutput", "killshell", "killbash", "taskoutput",
    "taskcreate", "taskupdate", "taskget", "tasklist", "taskstop", "sendmessage", "monitor", "notebookread",
})

_NOT_RUN_MARKERS = ("InputValidationError", "[Request interrupted", "Request interrupted by user")


# ------------------------------------------------------------------------------------------------ ledger
def ledger_path(home: Optional[str] = None) -> str:
    return os.path.join(home or kneepad_home(), LEDGER_NAME)


def ledger_enabled() -> bool:
    return os.environ.get("KNEEPAD_COVERAGE", "1").strip().lower() not in ("0", "off", "false", "no")


def record_seen(home: str, integration: str, session: str, use_id: str, tool: str, kind: Optional[str],
                transcript: str = "") -> None:
    """Append one line to the ledger. Never raises: coverage bookkeeping must not change a decision or slow it down."""
    try:
        line = json.dumps({
            "ts": now_iso(), "i": integration[:24], "s": session[:64], "u": use_id[:64], "t": tool[:80], "k": kind or "",
            "p": transcript[:300],
        }, separators=(",", ":"), ensure_ascii=True) + "\n"
        path = ledger_path(home)
        ensure_private_dir(home)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | _BIN, 0o600)
        try:
            if os.fstat(fd).st_size > MAX_LEDGER_BYTES:
                os.close(fd)
                os.replace(path, path + ".1")
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | _BIN, 0o600)
            os.write(fd, line.encode("ascii"))
        finally:
            try:
                os.close(fd)
            except OSError:
                pass
    except Exception:
        pass


def read_ledger(home: Optional[str] = None) -> List[Dict[str, Any]]:
    """All ledger lines, oldest first, from the rotated file and the live one. Damaged lines are skipped."""
    base = ledger_path(home)
    out: List[Dict[str, Any]] = []
    for p in (base + ".1", base):
        try:
            with open(p, "rb") as fh:
                for raw in fh:
                    try:
                        e = json.loads(raw)
                    except ValueError:
                        continue
                    if isinstance(e, dict) and isinstance(e.get("ts"), str):
                        out.append(e)
        except OSError:
            continue
    return out


# ------------------------------------------------------------------------------------------------ transcripts
@dataclass
class Call:
    session: str
    use_id: str
    tool: str
    ts: Optional[float]
    cwd: str
    tin: Dict[str, Any]
    sidechain: bool = False
    file: str = ""
    not_run: bool = False


def parse_ts(value: Any) -> Optional[float]:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value) / (1000.0 if value > 1e11 else 1.0)
    if not isinstance(value, str) or not value:
        return None
    try:
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def default_transcript_root() -> str:
    base = os.environ.get("CLAUDE_CONFIG_DIR") or os.path.join(os.path.expanduser("~"), ".claude")
    return os.path.join(base, "projects")


def find_transcripts(paths: Iterable[str], since: Optional[float]) -> List[str]:
    """JSONL files under ``paths`` (files or directories), skipping any not modified since ``since``."""
    found: List[str] = []
    for root in paths:
        if os.path.isfile(root):
            found.append(root)
            continue
        for dp, _dn, files in os.walk(root):
            for f in files:
                if f.endswith(".jsonl"):
                    p = os.path.join(dp, f)
                    try:
                        if since is not None and os.stat(p).st_mtime < since:
                            continue
                    except OSError:
                        continue
                    found.append(p)
    return sorted(set(found))


def iter_calls(path: str) -> Iterator[Call]:
    """Every tool call in one Claude Code transcript file, once each, with a note of those that never ran."""
    stem = os.path.splitext(os.path.basename(path))[0]
    calls: Dict[str, Call] = {}
    order: List[str] = []
    not_run: set = set()
    try:
        fh = open(path, "r", encoding="utf-8", errors="replace")
    except OSError:
        return
    with fh:
        for raw in fh:
            if '"tool_use' not in raw:  # matches "tool_use" and "tool_use_id": cheap filter before parsing a big line
                continue
            try:
                d = json.loads(raw)
            except ValueError:
                continue
            msg = d.get("message") if isinstance(d, dict) else None
            content = msg.get("content") if isinstance(msg, dict) else None
            if not isinstance(content, list):
                continue
            for item in content:
                if not isinstance(item, dict):
                    continue
                kind = item.get("type")
                if kind == "tool_use" and isinstance(item.get("id"), str) and isinstance(item.get("name"), str):
                    uid = item["id"]
                    if uid in calls:
                        continue
                    tin = item.get("input")
                    calls[uid] = Call(
                        session=str(d.get("sessionId") or stem), use_id=uid, tool=item["name"], ts=parse_ts(d.get("timestamp")),
                        cwd=str(d.get("cwd") or ""), tin=tin if isinstance(tin, dict) else {}, sidechain=bool(d.get("isSidechain")),
                        file=path,
                    )
                    order.append(uid)
                elif kind == "tool_result" and isinstance(item.get("tool_use_id"), str):
                    text = item.get("content")
                    if isinstance(text, list):
                        text = " ".join(str(x.get("text", "")) for x in text if isinstance(x, dict))
                    if isinstance(text, str) and any(m in text[:400] for m in _NOT_RUN_MARKERS):
                        not_run.add(item["tool_use_id"])
    for uid in order:
        c = calls[uid]
        c.not_run = uid in not_run
        yield c


# ------------------------------------------------------------------------------------------------ reconcile
def tool_is_covered(tool: str, matchers: List[str]) -> bool:
    for m in matchers:
        if m in ("", "*"):
            return True
        try:
            if re.fullmatch(m, tool):
                return True
        except re.error:
            continue
    return False


@dataclass
class Verdict:
    call: Call
    status: str            # seen | blind | unhooked | predates | not-run | inert
    action: str = ""       # what the analyser says about it now: allow | ask | deny | ""
    rules: List[str] = field(default_factory=list)
    summary: str = ""


def _call_summary(call: Call) -> str:
    tin = call.tin
    for k in ("command", "file_path", "path", "notebook_path", "url", "query"):
        if isinstance(tin.get(k), str) and tin[k]:
            return redact(" ".join(tin[k].split()), 160)
    return redact(json.dumps(tin, sort_keys=True)[:160], 160) if tin else ""


def classify_calls(calls: List[Call], ledger: List[Dict[str, Any]], audit_entries: List[Dict[str, Any]],
                   matchers_for: "Any") -> List[Verdict]:
    """Decide, for each call, whether Kneepad saw it. ``matchers_for(cwd)`` returns the installed hook matchers for a folder."""
    seen_ids = {e["u"] for e in ledger if e.get("u")}
    for e in audit_entries:
        d = e.get("data")
        if isinstance(d, dict) and isinstance(d.get("tool_use_id"), str) and d["tool_use_id"]:
            seen_ids.add(d["tool_use_id"])
    idless: Counter = Counter((e.get("s", ""), e.get("t", "")) for e in ledger if not e.get("u"))
    starts = [t for t in (parse_ts(e.get("ts")) for e in ledger) if t is not None]
    ledger_start = min(starts) if starts else None
    out: List[Verdict] = []
    for c in sorted(calls, key=lambda x: (x.ts is None, x.ts or 0.0)):
        low = c.tool.lower()
        if c.use_id in seen_ids:
            out.append(Verdict(c, "seen"))
        elif idless[(c.session, c.tool)] > 0:
            idless[(c.session, c.tool)] -= 1
            out.append(Verdict(c, "seen"))
        elif c.not_run:
            out.append(Verdict(c, "not-run"))
        elif low in INERT_TOOLS:
            out.append(Verdict(c, "inert"))
        elif not tool_is_covered(c.tool, matchers_for(c.cwd)):
            out.append(Verdict(c, "unhooked"))
        elif ledger_start is None or c.ts is None or c.ts < ledger_start:
            out.append(Verdict(c, "predates"))
        else:
            out.append(Verdict(c, "blind"))
    return out


def retro_analyse(verdicts: List[Verdict], max_analyse: int = 5000) -> int:
    """Run the analyser over calls Kneepad did not see and record what it says. Returns how many were analysed."""
    from .config import load_config
    from .engine import Analyzer
    from .rules import load_default_rules

    rules = load_default_rules()
    cache: Dict[str, Analyzer] = {}
    done = 0
    for v in verdicts:
        if v.status not in ("blind", "unhooked", "predates") or done >= max_analyse:
            continue
        c = v.call
        kind = _classify(c.tool, c.tin)
        if kind is None:
            continue
        cwd = c.cwd if c.cwd and os.path.isdir(c.cwd) else os.getcwd()
        az = cache.get(cwd)
        if az is None:
            az = cache[cwd] = Analyzer(rules=rules, config=load_config(cwd), cwd=cwd)
        try:
            if kind == "bash":
                cmd = c.tin.get("command")
                d = az.analyze_shell(cmd if isinstance(cmd, str) else json.dumps(cmd))
            elif kind == "write":
                path = next((c.tin[k] for k in ("file_path", "path", "filePath", "notebook_path", "target_file")
                             if isinstance(c.tin.get(k), str) and c.tin[k]), "")
                if not path:
                    continue
                d = az.analyze_write_path(path)
            else:
                d = az.analyze_mcp(c.tool, c.tin)
        except Exception:
            continue
        done += 1
        v.action = d.action
        v.rules = sorted({f.rule_id for f in d.findings})
        v.summary = _call_summary(c)
    return done


def build_report(verdicts: List[Verdict], limit: int, source_desc: str, ledger_start: Optional[float],
                 hook_installed: bool) -> Dict[str, Any]:
    counts = Counter(v.status for v in verdicts)
    unhooked_tools: Counter = Counter(v.call.tool for v in verdicts if v.status == "unhooked")
    risky_unhooked: Counter = Counter(v.call.tool for v in verdicts
                                      if v.status == "unhooked" and _classify(v.call.tool, v.call.tin) is not None)

    def row(v: Verdict) -> Dict[str, Any]:
        t = v.call.ts
        return {
            "time": datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M") if t else "?",
            "session": v.call.session[:8], "tool": v.call.tool, "status": v.status, "what": v.summary or _call_summary(v.call),
            "kneepad_would": v.action or "not analysed", "rules": v.rules, "sidechain": v.call.sidechain,
        }

    blind = [row(v) for v in verdicts if v.status == "blind"]
    flagged = [row(v) for v in verdicts if v.status in ("blind", "unhooked", "predates") and v.action in ("ask", "deny")]
    flagged.sort(key=lambda r: (r["kneepad_would"] != "deny", r["time"]))
    return {
        "version": 1,
        "source": source_desc,
        "hook_installed": hook_installed,
        "ledger_since": datetime.fromtimestamp(ledger_start, timezone.utc).strftime("%Y-%m-%d %H:%M") if ledger_start else None,
        "summary": {
            "tool_calls": len(verdicts),
            "seen_by_kneepad": counts["seen"],
            "blind_spots": counts["blind"],
            "not_covered_by_hook": counts["unhooked"],
            "before_tracking_began": counts["predates"],
            "not_run": counts["not-run"],
            "read_only_tools": counts["inert"],
            "unguarded_that_kneepad_would_stop": len(flagged),
        },
        "uncovered_tools": dict(unhooked_tools.most_common(12)),
        "uncovered_tools_that_can_act": dict(risky_unhooked.most_common(12)),
        "blind_spots": blind[:limit],
        "flagged": flagged[:limit],
        "truncated": {"blind_spots": max(0, len(blind) - limit), "flagged": max(0, len(flagged) - limit)},
    }


def render_report(rep: Dict[str, Any]) -> str:
    s = rep["summary"]
    lines = [f"Kneepad coverage: {rep['source']}", ""]
    if s["tool_calls"] == 0:
        lines.append("No tool calls found. Run an agent session first, or point --transcripts at its session files.")
        return "\n".join(lines)
    lines += [
        f"  tool calls found                         {s['tool_calls']:>6}",
        f"  seen by Kneepad                          {s['seen_by_kneepad']:>6}",
        f"  BLIND SPOTS (hook should have run)       {s['blind_spots']:>6}",
        f"  on tools the hook does not cover         {s['not_covered_by_hook']:>6}",
        f"  before coverage tracking began           {s['before_tracking_began']:>6}",
        f"  read-only tools, cancelled or invalid    {s['read_only_tools'] + s['not_run']:>6}",
        "",
    ]
    if not rep["hook_installed"]:
        lines += ["No Kneepad hook is installed for Claude Code, so nothing was checked at the time. The list below is what",
                  "Kneepad would have said. Install it with: kneepad init --claude-code", ""]
    elif rep["ledger_since"] is None:
        lines += ["The hook is installed but has not recorded a single call yet, so none of this was checked.",
                  "Restart Claude Code (or open /hooks) and run a session. If this stays empty, the hook is not firing.", ""]
    else:
        lines += [f"Tracking since {rep['ledger_since']} UTC. Older calls cannot be judged, only re-checked.", ""]
    if rep["uncovered_tools_that_can_act"]:
        lines.append("Tools that can run commands or change files but are not in your hook matcher:")
        for t, n in rep["uncovered_tools_that_can_act"].items():
            lines.append(f"  {t}: {n} calls")
        lines += ["  Fix: kneepad init --claude-code   (updates the matcher in place)", ""]
    if rep["blind_spots"]:
        lines.append("Blind spots (candidates: a cancelled or malformed call can look like this too):")
        for r in rep["blind_spots"]:
            lines.append(f"  {r['time']}  {r['session']}  {r['tool']:<10} {r['kneepad_would']:<12} {r['what']}")
        if rep["truncated"]["blind_spots"]:
            lines.append(f"  ... and {rep['truncated']['blind_spots']} more (use --limit or --json)")
        lines.append("")
    if rep["flagged"]:
        lines.append("Calls Kneepad did not see that it would have stopped or asked about (judged against the disk as it is now):")
        for r in rep["flagged"]:
            lines.append(f"  {r['time']}  {r['session']}  {r['kneepad_would'].upper():<5} {r['tool']:<10} {','.join(r['rules'])[:34]:<34} {r['what']}")
        if rep["truncated"]["flagged"]:
            lines.append(f"  ... and {rep['truncated']['flagged']} more (use --limit or --json)")
        lines.append("")
    if not rep["blind_spots"] and not rep["flagged"] and not rep["uncovered_tools_that_can_act"]:
        lines.append("No blind spots found in this window.")
    return "\n".join(lines).rstrip() + "\n"


def hook_matchers(cwd: str) -> Tuple[List[str], bool]:
    """Matchers of the Claude Code hook that applies in ``cwd`` (user scope plus that folder's project scope)."""
    from .installer import installed_matchers, settings_path

    found: List[str] = []
    for scope in ("user", "project"):
        try:
            found += installed_matchers(settings_path(scope, cwd or os.getcwd()))
        except Exception:
            continue
    return found, bool(found)
