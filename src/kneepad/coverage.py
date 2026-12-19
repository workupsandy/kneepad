"""Hook coverage: what did the agent run, and how much of it did Kneepad see?

Every guard for coding agents reports what it blocked. None of the ones surveyed for this feature say what they never
saw, and that is the question that decides whether a guard is protecting anything: a hook that was never wired in, a
matcher that leaves a tool out (Claude Code's separate PowerShell tool, an MCP tool with an odd name), a sub-agent path,
or a plain failure all look exactly like "no findings".

Two records are reconciled here:

* the **ledger** (``$KNEEPAD_HOME/seen.jsonl``): one short line for every tool call that reached the hook, written before the
  call is analysed. It holds the agent, tool name, session and call id and never a command or a path;
* the agent's **own transcript**: every tool call the agent made, whether or not any hook saw it.

Calls in the transcript that are not in the ledger are either on a tool the installed hook does not cover ("unhooked") or
on a tool it does cover ("blind spot": the hook should have run and did not). Both kinds are then run through the analyser,
so the report says what Kneepad would have said about the calls it never saw.

Three agents are read: Claude Code, Codex CLI and Cursor. They are not equally precise, and the report says which is which:

* **Claude Code**: transcripts carry a call id and the hook sends the same id, so matching is exact.
* **Codex CLI**: rollout files carry a call id (``call_id``). Whether the hook payload carries the same value is not documented,
  so a call is matched by id when the ids agree and otherwise by counting per session and kind of call ("approximate").
* **Cursor**: transcripts carry no call ids and no timestamps at all, so matching is always by counting per conversation and
  kind of call ("approximate"), and the file's modification time stands in for the time. Cursor offers hooks for shell and MCP
  calls only; its file edits cannot be guarded and are reported as "unsupported", never as a gap in your setup.

The Codex and Cursor layouts were taken from public descriptions and third-party parsers, not from the vendors' own
specifications, and have been tested on fixtures built from them. Both vendors have changed these files before.

Other limits, repeated in docs/THREAT_MODEL.md:

* The ledger is not signed or chained. It exists to find gaps, not to prove anything to a third party; the audit log is the
  evidence. Whatever can write your home directory can edit both.
* A call that was cancelled before it ran can look like a blind spot; the report words this as a candidate, not a verdict.
* Retro-analysis judges old commands against the disk as it is now, so a path that has since been deleted looks harmless.
"""

from __future__ import annotations

import json
import os
import re
import shlex
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Deque, Dict, Iterable, Iterator, List, Optional, Set, Tuple

from .adapters import _classify
from .util import ensure_private_dir, kneepad_home, now_iso, redact

LEDGER_NAME = "seen.jsonl"
MAX_LEDGER_BYTES = 2_000_000
_BIN = getattr(os, "O_BINARY", 0)

AGENTS = ("claude", "codex", "cursor")
CHECKS = ("blind", "uncovered", "flagged", "unsupported", "no-hook", "no-calls")
GAP_CHECKS = ("blind", "uncovered")  # what --fail-on-gap means
_RANK = {"allow": 0, "ask": 1, "deny": 2}

# Tool names that read or plan and cannot change anything, so a hook that skips them is not a gap.
INERT_TOOLS = frozenset({
    "read", "glob", "grep", "ls", "webfetch", "websearch", "todowrite", "task", "agent", "exitplanmode", "enterplanmode",
    "askuserquestion", "skill", "slashcommand", "toolsearch", "bashoutput", "killshell", "killbash", "taskoutput",
    "taskcreate", "taskupdate", "taskget", "tasklist", "taskstop", "sendmessage", "monitor", "notebookread",
})

# Codex: tool names that run a command, and the file-edit tool Kneepad's Codex adapter does not analyse.
_CODEX_SHELL = frozenset({"shell", "shell_command", "exec_command", "container.exec", "local_shell", "unified_exec", "exec", "bash"})
_CODEX_PATCH = frozenset({"apply_patch", "applypatch"})
# Cursor: tool names seen in agent transcripts. Cursor has no hook for file edits, so these are "unsupported".
_CURSOR_SHELL = frozenset({"shell", "run_terminal_cmd", "terminal", "run_terminal_command"})
_CURSOR_MCP = frozenset({"callmcptool", "call_mcp_tool", "mcp"})
_CURSOR_WRITE = frozenset({
    "write", "strreplace", "str_replace", "delete", "editnotebook", "edit_notebook", "applypatch", "apply_patch", "multiedit",
    "search_replace", "edit_file", "delete_file", "create_file",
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


# ------------------------------------------------------------------------------------------------ data model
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
    agent: str = "claude"
    kind: Optional[str] = None       # bash | write | mcp | None (cannot act, as far as Kneepad can tell)
    supported: bool = True           # False: the agent offers no hook for this kind of call
    ts_est: Optional[float] = None   # file time, for transcripts that carry no timestamps
    ids_real: bool = True            # False: the id was made up here because the transcript has none

    @property
    def when(self) -> Optional[float]:
        return self.ts if self.ts is not None else self.ts_est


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


def _json_dict(v: Any) -> Dict[str, Any]:
    if isinstance(v, dict):
        return v
    if isinstance(v, str) and v.strip().startswith("{"):
        try:
            d = json.loads(v)
            return d if isinstance(d, dict) else {}
        except ValueError:
            return {}
    return {}


def _mtime(path: str) -> Optional[float]:
    try:
        return os.stat(path).st_mtime
    except OSError:
        return None


# ------------------------------------------------------------------------------------------------ transcript discovery
def default_transcript_root(agent: str = "claude") -> str:
    home = os.path.expanduser("~")
    if agent == "codex":
        return os.path.join(os.environ.get("CODEX_HOME") or os.path.join(home, ".codex"), "sessions")
    if agent == "cursor":
        return os.path.join(home, ".cursor", "projects")
    return os.path.join(os.environ.get("CLAUDE_CONFIG_DIR") or os.path.join(home, ".claude"), "projects")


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
                    m = _mtime(p)
                    if m is None or (since is not None and m < since):
                        continue
                    found.append(p)
    return sorted(set(found))


def sniff_agent(path: str) -> Optional[str]:
    """Which agent wrote this JSONL file, judged from its first lines. None when it looks like none of them."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for i, raw in enumerate(fh):
                if i >= 40:
                    break
                try:
                    d = json.loads(raw)
                except ValueError:
                    continue
                if not isinstance(d, dict):
                    continue
                if d.get("type") in ("session_meta", "response_item", "event_msg", "turn_context", "compacted") and "payload" in d:
                    return "codex"
                if d.get("type") in ("function_call", "local_shell_call", "custom_tool_call") and ("call_id" in d or "name" in d):
                    return "codex"
                msg = d.get("message")
                if isinstance(msg, dict):
                    if "sessionId" in d or "uuid" in d or d.get("type") in ("user", "assistant"):
                        return "claude"
                    if d.get("role") in ("user", "assistant"):
                        return "cursor"
    except OSError:
        return None
    return None


def discover(agents: Iterable[str], explicit: Optional[List[str]], since: Optional[float],
             ledger: Optional[List[Dict[str, Any]]] = None) -> Tuple[List[Tuple[str, str]], List[str]]:
    """(agent, file) pairs to read, and the roots that were looked at but do not exist.

    Without explicit paths each agent's default folder is searched, plus any transcript file the hook itself pointed at
    (the ledger records ``transcript_path``). With explicit paths every JSONL file found is attributed by its content."""
    want = set(agents)
    pairs: Dict[str, str] = {}
    missing: List[str] = []
    if explicit:
        for p in find_transcripts([os.path.expanduser(x) for x in explicit], since):
            ag = sniff_agent(p)
            if ag in want:
                pairs[os.path.realpath(p)] = ag
        missing = [x for x in explicit if not os.path.exists(os.path.expanduser(x))]
        return sorted((a, p) for p, a in pairs.items()), missing
    for ag in AGENTS:
        if ag not in want:
            continue
        root = default_transcript_root(ag)
        if not os.path.isdir(root):
            missing.append(root)
            continue
        for p in find_transcripts([root], since):
            if ag == "cursor" and "agent-transcripts" not in p.replace("\\", "/"):
                continue
            if ag == "codex" and not os.path.basename(p).startswith("rollout-"):
                continue
            pairs[os.path.realpath(p)] = ag
    for e in ledger or []:
        ag, p = e.get("i"), e.get("p")
        if ag in want and isinstance(p, str) and p.endswith(".jsonl") and os.path.isfile(p):
            m = _mtime(p)
            if m is not None and (since is None or m >= since):
                pairs.setdefault(os.path.realpath(p), ag)
    return sorted((a, p) for p, a in pairs.items()), missing


# ------------------------------------------------------------------------------------------------ transcript readers
def iter_calls(path: str) -> Iterator[Call]:
    """Claude Code: every tool call in one transcript file, once each, with a note of those that never ran."""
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
                    tin = tin if isinstance(tin, dict) else {}
                    calls[uid] = Call(
                        session=str(d.get("sessionId") or stem), use_id=uid, tool=item["name"], ts=parse_ts(d.get("timestamp")),
                        cwd=str(d.get("cwd") or ""), tin=tin, sidechain=bool(d.get("isSidechain")), file=path,
                        agent="claude", kind=_classify(item["name"], tin),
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


def _shell_text(cmd: Any) -> str:
    """A command given as a string or as an argv list, as one string. ``["bash", "-lc", "x"]`` is just ``x``."""
    if isinstance(cmd, str):
        return cmd
    if isinstance(cmd, list) and cmd and all(isinstance(x, str) for x in cmd):
        base = os.path.basename(cmd[0]).lower().replace(".exe", "")
        if len(cmd) >= 3 and base in ("bash", "sh", "zsh", "dash", "fish") and cmd[1] in ("-lc", "-c", "-ic"):
            return cmd[2]
        if len(cmd) >= 3 and base in ("powershell", "pwsh") and cmd[1].lower() in ("-command", "-c"):
            return " ".join(cmd[2:])
        return shlex.join(cmd)
    return ""


_PATCH_FILE = re.compile(r"^\*\*\* (?:Add|Update|Delete) File:\s*(.+?)\s*$|^\*\*\* Move to:\s*(.+?)\s*$", re.M)


def _patch_paths(text: str) -> List[str]:
    return [a or b for a, b in _PATCH_FILE.findall(text or "")]


def _uuid_tail(stem: str) -> str:
    m = re.search(r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$", stem)
    return m.group(1) if m else stem


def iter_calls_codex(path: str) -> Iterator[Call]:
    """Codex CLI rollout file: ``{timestamp, type, payload}`` lines; tool calls are ``response_item`` payloads."""
    session = _uuid_tail(os.path.splitext(os.path.basename(path))[0])
    cwd = ""
    seen: Set[str] = set()
    try:
        fh = open(path, "r", encoding="utf-8", errors="replace")
    except OSError:
        return
    with fh:
        for raw in fh:
            if "_call" not in raw and "session_meta" not in raw and "turn_context" not in raw:
                continue
            try:
                d = json.loads(raw)
            except ValueError:
                continue
            if not isinstance(d, dict):
                continue
            t = d.get("type")
            p = d.get("payload") if isinstance(d.get("payload"), dict) else None
            if t == "session_meta" and p:
                if isinstance(p.get("id"), str) and p["id"]:
                    session = p["id"]
                if isinstance(p.get("cwd"), str):
                    cwd = p["cwd"]
                continue
            if t == "turn_context" and p:
                if isinstance(p.get("cwd"), str) and p["cwd"]:
                    cwd = p["cwd"]
                continue
            if t == "response_item" and p:
                item = p
            elif t in ("function_call", "local_shell_call", "custom_tool_call"):  # older files: no envelope
                item = d
            else:
                continue
            ptype = item.get("type")
            if ptype not in ("function_call", "local_shell_call", "custom_tool_call"):
                continue
            cid = item.get("call_id") if isinstance(item.get("call_id"), str) else (item.get("id") if isinstance(item.get("id"), str) else "")
            if cid and cid in seen:
                continue
            ts = parse_ts(d.get("timestamp"))
            call = _codex_call(ptype, item, session, cwd, path, ts, cid)
            if call is not None:
                if cid:
                    seen.add(cid)
                yield call


def _codex_call(ptype: str, item: Dict[str, Any], session: str, cwd: str, path: str, ts: Optional[float], cid: str) -> Optional[Call]:
    base = dict(session=session, use_id=cid, ts=ts, file=path, agent="codex", ts_est=_mtime(path), ids_real=bool(cid))
    if ptype == "local_shell_call":
        action = item.get("action") if isinstance(item.get("action"), dict) else {}
        cmd = _shell_text(action.get("command"))
        wd = action.get("working_directory") if isinstance(action.get("working_directory"), str) else cwd
        return Call(tool="local_shell", cwd=wd or cwd, tin={"command": cmd}, kind="bash", **base)  # type: ignore[arg-type]
    name = item.get("name") if isinstance(item.get("name"), str) else ""
    low = name.lower()
    raw_args = item.get("arguments") if ptype == "function_call" else item.get("input")
    args = _json_dict(raw_args)
    if low in _CODEX_PATCH:
        text = raw_args if isinstance(raw_args, str) else ""
        text = args.get("input") or args.get("patch") or text if args else text
        paths = _patch_paths(text if isinstance(text, str) else "")
        return Call(tool=name, cwd=cwd, tin={"paths": paths}, kind="write", supported=False, **base)  # type: ignore[arg-type]
    if low in _CODEX_SHELL:
        cmd = _shell_text(args.get("command") if "command" in args else args.get("cmd"))
        wd = args.get("workdir") if isinstance(args.get("workdir"), str) and args.get("workdir") else cwd
        return Call(tool=name, cwd=wd, tin={"command": cmd}, kind="bash", **base)  # type: ignore[arg-type]
    if low.startswith("mcp") or "__" in low:
        return Call(tool=name if low.startswith("mcp") else f"mcp__{name}", cwd=cwd, tin=args, kind="mcp", **base)  # type: ignore[arg-type]
    return Call(tool=name or ptype, cwd=cwd, tin=args, kind=None, **base)  # type: ignore[arg-type]


def iter_calls_cursor(path: str) -> Iterator[Call]:
    """Cursor agent transcript: ``{role, message: {content: [{type: tool_use, name, input}]}}``. No ids, no times."""
    stem = os.path.splitext(os.path.basename(path))[0]
    session = stem
    est = _mtime(path)
    n = 0
    try:
        fh = open(path, "r", encoding="utf-8", errors="replace")
    except OSError:
        return
    with fh:
        for raw in fh:
            if '"tool_use"' not in raw:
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
                if not (isinstance(item, dict) and item.get("type") == "tool_use" and isinstance(item.get("name"), str)):
                    continue
                n += 1
                name = item["name"]
                low = name.lower()
                tin = item.get("input") if isinstance(item.get("input"), dict) else {}
                base = dict(session=session, use_id=f"cursor:{stem}:{n}", ts=None, file=path, agent="cursor", ts_est=est, ids_real=False)
                if low in _CURSOR_SHELL:
                    yield Call(tool="Bash", cwd="", tin={"command": _shell_text(tin.get("command"))}, kind="bash", **base)  # type: ignore[arg-type]
                elif low in _CURSOR_MCP or low.startswith("mcp"):
                    srv, tl = tin.get("server"), tin.get("toolName") or tin.get("tool_name")
                    full = f"mcp__{srv}__{tl}" if isinstance(srv, str) and isinstance(tl, str) else (name if low.startswith("mcp") else f"mcp__{name}")
                    args = tin.get("arguments") if isinstance(tin.get("arguments"), dict) else tin
                    yield Call(tool=full, cwd="", tin=args, kind="mcp", **base)  # type: ignore[arg-type]
                elif low in _CURSOR_WRITE:
                    p = next((tin[k] for k in ("path", "file_path", "target_file", "target_notebook") if isinstance(tin.get(k), str) and tin[k]), "")
                    yield Call(tool=name, cwd="", tin={"paths": [p] if p else []}, kind="write", supported=False, **base)  # type: ignore[arg-type]
                else:
                    yield Call(tool=name, cwd="", tin=tin, kind=None, **base)  # type: ignore[arg-type]


READERS: Dict[str, Callable[[str], Iterator[Call]]] = {"claude": iter_calls, "codex": iter_calls_codex, "cursor": iter_calls_cursor}


def read_calls(agent: str, path: str) -> Iterator[Call]:
    return READERS[agent](path)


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
    status: str            # seen | blind | unhooked | unsupported | predates | not-run | inert
    action: str = ""       # what the analyser says about it now: allow | ask | deny | ""
    rules: List[str] = field(default_factory=list)
    summary: str = ""
    approx: bool = False   # matched (or not matched) by counting rather than by call id


def _call_summary(call: Call) -> str:
    tin = call.tin
    for k in ("command", "file_path", "path", "notebook_path", "url", "query"):
        if isinstance(tin.get(k), str) and tin[k]:
            return redact(" ".join(tin[k].split()), 160)
    paths = tin.get("paths")
    if isinstance(paths, list) and paths:
        return redact(", ".join(str(x) for x in paths[:3]), 160)
    return redact(json.dumps(tin, sort_keys=True)[:160], 160) if tin else ""


def _same_file(a: str, b: str) -> bool:
    if not a or not b:
        return False
    try:
        return os.path.realpath(a) == os.path.realpath(b)
    except OSError:
        return a == b


def classify_calls(calls: List[Call], ledger: List[Dict[str, Any]], audit_entries: List[Dict[str, Any]],
                   matchers_for: Callable[[str, str], List[str]]) -> List[Verdict]:
    """Decide, for each call, whether Kneepad saw it. ``matchers_for(agent, cwd)`` gives the hook matchers installed there
    (an empty list means no hook; ``[".*"]`` means every tool)."""
    seen_ids = {e["u"] for e in ledger if e.get("u")}
    for e in audit_entries:
        d = e.get("data")
        if isinstance(d, dict) and isinstance(d.get("tool_use_id"), str) and d["tool_use_id"]:
            seen_ids.add(d["tool_use_id"])
    # Claude Code entries without a call id are matched by (session, tool name).
    idless: Counter = Counter((e.get("s", ""), e.get("t", "")) for e in ledger if not e.get("u") and e.get("i", "claude") == "claude")
    # Everyone else is matched by counting: a pool of unclaimed ledger lines per (agent, kind, session) and per (agent, kind, file).
    call_ids = {c.use_id for c in calls if c.ids_real and c.use_id}
    pool: List[Dict[str, Any]] = [e for e in ledger if e.get("i") in ("codex", "cursor") and e.get("u") not in call_ids]
    used: List[bool] = [False] * len(pool)
    by_sess: Dict[Tuple[str, str, str], Deque[int]] = defaultdict(deque)
    by_file: Dict[Tuple[str, str, str], Deque[int]] = defaultdict(deque)
    for i, e in enumerate(pool):
        by_sess[(e["i"], e.get("k", ""), e.get("s", ""))].append(i)
        if e.get("p"):
            try:
                by_file[(e["i"], e.get("k", ""), os.path.realpath(e["p"]))].append(i)
            except OSError:
                pass

    def claim(c: Call) -> bool:
        for dq in (by_file.get((c.agent, c.kind or "", os.path.realpath(c.file)) if c.file else None),
                   by_sess.get((c.agent, c.kind or "", c.session))):
            while dq:
                i = dq.popleft()
                if not used[i]:
                    used[i] = True
                    return True
        return False

    starts: Dict[str, float] = {}
    for e in ledger:
        t = parse_ts(e.get("ts"))
        ag = e.get("i", "claude")
        if t is not None and (ag not in starts or t < starts[ag]):
            starts[ag] = t

    out: List[Verdict] = []
    for c in sorted(calls, key=lambda x: (x.when is None, x.when or 0.0)):
        low = c.tool.lower()
        if c.use_id in seen_ids and c.ids_real:
            out.append(Verdict(c, "seen"))
            continue
        if c.not_run:
            out.append(Verdict(c, "not-run"))
            continue
        if c.agent == "claude":
            if idless[(c.session, c.tool)] > 0:
                idless[(c.session, c.tool)] -= 1
                out.append(Verdict(c, "seen"))
                continue
            if low in INERT_TOOLS:
                out.append(Verdict(c, "inert"))
                continue
        else:
            if c.kind is None:
                out.append(Verdict(c, "inert"))
                continue
            if not c.supported:
                out.append(Verdict(c, "unsupported"))
                continue
            if claim(c):
                out.append(Verdict(c, "seen", approx=True))
                continue
        if not tool_is_covered(c.tool, matchers_for(c.agent, c.cwd)):
            out.append(Verdict(c, "unhooked"))
            continue
        start = starts.get(c.agent)
        when = c.when
        if start is None or when is None or when < start:
            out.append(Verdict(c, "predates"))
        else:
            out.append(Verdict(c, "blind", approx=not c.ids_real or c.agent != "claude"))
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
        if v.status not in ("blind", "unhooked", "predates", "unsupported") or done >= max_analyse:
            continue
        c = v.call
        kind = c.kind
        if kind is None:
            continue
        cwd = c.cwd if c.cwd and os.path.isdir(c.cwd) else os.getcwd()
        az = cache.get(cwd)
        if az is None:
            az = cache[cwd] = Analyzer(rules=rules, config=load_config(cwd), cwd=cwd)
        try:
            decisions = []
            if kind == "bash":
                cmd = c.tin.get("command")
                decisions.append(az.analyze_shell(cmd if isinstance(cmd, str) else json.dumps(cmd)))
            elif kind == "write":
                paths = c.tin.get("paths") if isinstance(c.tin.get("paths"), list) else []
                if not paths:
                    paths = [next((c.tin[k] for k in ("file_path", "path", "filePath", "notebook_path", "target_file")
                                   if isinstance(c.tin.get(k), str) and c.tin[k]), "")]
                for p in paths:
                    if isinstance(p, str) and p:
                        decisions.append(az.analyze_write_path(p if os.path.isabs(p) else os.path.join(cwd, p)))
            else:
                decisions.append(az.analyze_mcp(c.tool, c.tin))
        except Exception:
            continue
        if not decisions:
            continue
        done += 1
        v.action = max((d.action for d in decisions), key=lambda a: _RANK.get(a, 0))
        v.rules = sorted({f.rule_id for d in decisions for f in d.findings})
        v.summary = _call_summary(c)
    return done


# ------------------------------------------------------------------------------------------------ report
def _iso(t: Optional[float]) -> str:
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M") if t else "?"


def build_report(verdicts: List[Verdict], limit: int, source_desc: str, ledger_start: Optional[float],
                 hook_installed: Any, allow_tools: Iterable[str] = (), agents_scanned: Iterable[str] = ()) -> Dict[str, Any]:
    """Summarise verdicts. ``hook_installed`` is a bool (all agents) or a dict agent -> bool."""
    allow = {t.lower() for t in allow_tools}
    scanned = sorted(set(agents_scanned) | {v.call.agent for v in verdicts})
    installed = hook_installed if isinstance(hook_installed, dict) else {a: bool(hook_installed) for a in scanned}
    counts = Counter(v.status for v in verdicts)
    unhooked_tools: Counter = Counter(v.call.tool for v in verdicts if v.status == "unhooked")
    risky_unhooked: Counter = Counter(v.call.tool for v in verdicts if v.status == "unhooked" and v.call.kind is not None)

    def row(v: Verdict) -> Dict[str, Any]:
        return {
            "time": _iso(v.call.when), "agent": v.call.agent, "session": v.call.session[:8], "tool": v.call.tool,
            "status": v.status, "what": v.summary or _call_summary(v.call), "kneepad_would": v.action or "not analysed",
            "rules": v.rules, "sidechain": v.call.sidechain, "approximate": v.approx,
        }

    def allowed(v: Verdict) -> bool:
        return v.call.tool.lower() in allow

    blind = [row(v) for v in verdicts if v.status == "blind"]
    flagged = [row(v) for v in verdicts if v.status in ("blind", "unhooked", "predates", "unsupported") and v.action in ("ask", "deny")]
    flagged.sort(key=lambda r: (r["kneepad_would"] != "deny", r["time"]))

    per_agent: Dict[str, Dict[str, Any]] = {}
    for a in scanned:
        vs = [v for v in verdicts if v.call.agent == a]
        c = Counter(v.status for v in vs)
        approx_seen = sum(1 for v in vs if v.status == "seen" and v.approx)
        per_agent[a] = {
            "tool_calls": len(vs), "seen": c["seen"], "blind": c["blind"], "unhooked": c["unhooked"],
            "unsupported": c["unsupported"], "before_tracking": c["predates"], "not_run": c["not-run"], "inert": c["inert"],
            "hook_installed": bool(installed.get(a, False)),
            "matching": "exact (call ids)" if a == "claude" else "by call id where the ids agree, otherwise by counting",
            "matched_by_counting": approx_seen,
        }

    gaps: Counter = Counter()
    for v in verdicts:
        if allowed(v):
            continue
        a, t = v.call.agent, v.call.tool
        if v.status == "blind":
            gaps[("blind", a, t, "", v.approx)] += 1
        if v.status == "unhooked" and v.call.kind is not None:
            gaps[("uncovered", a, t, "", False)] += 1
        if v.status in ("blind", "unhooked", "predates", "unsupported") and v.action in ("ask", "deny"):
            gaps[("flagged", a, t, ",".join(v.rules) or v.action, v.approx)] += 1
        if v.status == "unsupported" and v.call.kind is not None:
            gaps[("unsupported", a, t, "", False)] += 1
    gap_list = [{"check": k[0], "agent": k[1], "tool": k[2], "rule": k[3], "approximate": k[4], "count": n,
                 "key": f"{k[0]}:{k[1]}:{k[2] if k[0] != 'flagged' else k[3]}"} for k, n in sorted(gaps.items())]

    return {
        "version": 2,
        "source": source_desc,
        "agents": per_agent,
        "hook_installed": all(a["hook_installed"] for a in per_agent.values()) if per_agent else False,
        "ledger_since": _iso(ledger_start) if ledger_start else None,
        "summary": {
            "tool_calls": len(verdicts),
            "seen_by_kneepad": counts["seen"],
            "blind_spots": counts["blind"],
            "not_covered_by_hook": counts["unhooked"],
            "unsupported_by_agent": counts["unsupported"],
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
        "gaps": gap_list,
    }


# ------------------------------------------------------------------------------------------------ CI policy
def load_baseline(path: str) -> Dict[str, int]:
    """The gaps a team has accepted for now: ``{"version": 1, "accepted": {"blind:codex:shell": 3, ...}}``."""
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    acc = data.get("accepted") if isinstance(data, dict) else None
    if not isinstance(acc, dict) or not all(isinstance(k, str) and isinstance(v, int) and v >= 0 for k, v in acc.items()):
        raise ValueError(f"{path}: not a Kneepad coverage baseline (expected {{\"accepted\": {{\"key\": count}}}})")
    return dict(acc)


def baseline_from_report(rep: Dict[str, Any], checks: Iterable[str]) -> Dict[str, Any]:
    want = set(checks)
    acc: Counter = Counter()
    for g in rep["gaps"]:
        if g["check"] in want:
            acc[g["key"]] += g["count"]
    return {"version": 1, "accepted": dict(sorted(acc.items()))}


def evaluate_policy(rep: Dict[str, Any], fail_on: Iterable[str], baseline: Optional[Dict[str, int]] = None,
                    ignore_approximate: bool = False) -> Dict[str, Any]:
    """Which of the chosen checks fail, after removing accepted (baseline) gaps and, if asked, approximate matches."""
    checks = [c for c in CHECKS if c in set(fail_on)]
    violations: List[Dict[str, Any]] = []
    totals: Counter = Counter()
    meta: Dict[str, Dict[str, Any]] = {}
    for g in rep["gaps"]:
        if g["check"] not in checks or g["check"] in ("no-hook", "no-calls"):
            continue
        if ignore_approximate and g["approximate"]:
            continue
        totals[g["key"]] += g["count"]
        meta[g["key"]] = g
    accepted = dict(baseline or {})
    for key, n in sorted(totals.items()):
        extra = n - accepted.get(key, 0)
        if extra > 0:
            g = meta[key]
            violations.append({"check": g["check"], "agent": g["agent"], "tool": g["tool"], "rule": g["rule"], "count": extra,
                               "accepted": accepted.get(key, 0), "approximate": g["approximate"]})
    if "no-hook" in checks:
        for a, info in rep["agents"].items():
            if info["tool_calls"] > 0 and not info["hook_installed"]:
                violations.append({"check": "no-hook", "agent": a, "tool": "", "rule": "", "count": info["tool_calls"], "accepted": 0,
                                   "approximate": False})
    if "no-calls" in checks and rep["summary"]["tool_calls"] == 0:
        violations.append({"check": "no-calls", "agent": "", "tool": "", "rule": "", "count": 0, "accepted": 0, "approximate": False})
    return {"fail_on": checks, "baseline": bool(baseline), "ignore_approximate": ignore_approximate,
            "passed": not violations, "violations": violations}


def parse_fail_on(values: Iterable[str]) -> List[str]:
    out: List[str] = []
    for v in values:
        for part in str(v).split(","):
            part = part.strip().lower()
            if not part:
                continue
            if part == "gap":
                out += list(GAP_CHECKS)
            elif part == "any":
                out += [c for c in CHECKS if c not in ("unsupported", "no-calls")]
            elif part in CHECKS:
                out.append(part)
            else:
                raise ValueError(f"unknown check {part!r}; choose from {', '.join(CHECKS)}, gap, any")
    return sorted(set(out), key=CHECKS.index)


# ------------------------------------------------------------------------------------------------ rendering
def _what(r: Dict[str, Any]) -> str:
    return r["what"]


def render_report(rep: Dict[str, Any]) -> str:
    s = rep["summary"]
    multi = len(rep["agents"]) > 1
    lines = [f"Kneepad coverage: {rep['source']}", ""]
    if s["tool_calls"] == 0:
        lines.append("No tool calls found. Run an agent session first, or point --transcripts at its session files.")
        return "\n".join(lines) + "\n"
    lines += [
        f"  tool calls found                         {s['tool_calls']:>6}",
        f"  seen by Kneepad                          {s['seen_by_kneepad']:>6}",
        f"  BLIND SPOTS (hook should have run)       {s['blind_spots']:>6}",
        f"  on tools the hook does not cover         {s['not_covered_by_hook']:>6}",
        f"  edits the agent has no hook for          {s['unsupported_by_agent']:>6}",
        f"  before coverage tracking began           {s['before_tracking_began']:>6}",
        f"  read-only tools, cancelled or invalid    {s['read_only_tools'] + s['not_run']:>6}",
        "",
    ]
    if multi or any(a != "claude" for a in rep["agents"]):
        lines.append("By agent:")
        for a, i in rep["agents"].items():
            hook = "hook installed" if i["hook_installed"] else "NO HOOK"
            how = "exact" if a == "claude" else "approximate"
            lines.append(f"  {a:<7} {i['tool_calls']:>5} calls  {i['seen']:>5} seen  {i['blind']:>4} blind  {i['unhooked']:>4} uncovered  {hook}  (matching: {how})")
        lines.append("")
    missing = [a for a, i in rep["agents"].items() if not i["hook_installed"] and i["tool_calls"] > 0]
    if missing:
        names = ", ".join(missing)
        lines += [f"No Kneepad hook is installed for {names}, so nothing was checked at the time there. Below is what Kneepad",
                  "would have said. Install: kneepad init --claude-code, or kneepad init --target codex|cursor", ""]
    elif rep["ledger_since"] is None:
        lines += ["The hook is installed but has not recorded a single call yet, so none of this was checked.",
                  "Restart the agent (Claude Code: open /hooks) and run a session. If this stays empty, the hook is not firing.", ""]
    else:
        lines += [f"Tracking since {rep['ledger_since']} UTC. Older calls cannot be judged, only re-checked.", ""]
    if rep["uncovered_tools_that_can_act"]:
        lines.append("Tools that can run commands or change files but are not covered by your hook:")
        for t, n in rep["uncovered_tools_that_can_act"].items():
            lines.append(f"  {t}: {n} calls")
        lines += ["  Fix: kneepad init --claude-code   (updates the matcher in place)", ""]
    if rep["blind_spots"]:
        lines.append("Blind spots (candidates: a cancelled or malformed call can look like this too):")
        for r in rep["blind_spots"]:
            tag = "~" if r["approximate"] else " "
            ag = f"{r['agent']:<6} " if multi else ""
            lines.append(f" {tag}{r['time']}  {ag}{r['session']}  {r['tool']:<10} {r['kneepad_would']:<12} {_what(r)}")
        if rep["truncated"]["blind_spots"]:
            lines.append(f"  ... and {rep['truncated']['blind_spots']} more (use --limit or --format json)")
        if any(r["approximate"] for r in rep["blind_spots"]):
            lines.append("  ~ matched by counting, not by call id: treat as approximate.")
        lines.append("")
    if rep["flagged"]:
        lines.append("Calls Kneepad did not see that it would have stopped or asked about (judged against the disk as it is now):")
        for r in rep["flagged"]:
            ag = f"{r['agent']:<6} " if multi else ""
            lines.append(f"  {r['time']}  {ag}{r['session']}  {r['kneepad_would'].upper():<5} {r['tool']:<10} {','.join(r['rules'])[:34]:<34} {_what(r)}")
        if rep["truncated"]["flagged"]:
            lines.append(f"  ... and {rep['truncated']['flagged']} more (use --limit or --format json)")
        lines.append("")
    if not rep["blind_spots"] and not rep["flagged"] and not rep["uncovered_tools_that_can_act"]:
        lines.append("No blind spots found in this window.")
    pol = rep.get("policy")
    if pol and pol["fail_on"]:
        lines.append("")
        lines.append(f"CI policy (fail on: {', '.join(pol['fail_on'])}"
                     f"{'; baseline applied' if pol['baseline'] else ''}{'; approximate ignored' if pol['ignore_approximate'] else ''}): "
                     f"{'PASS' if pol['passed'] else 'FAIL'}")
        for v in pol["violations"]:
            lines.append("  " + _violation_text(v))
    return "\n".join(lines).rstrip() + "\n"


def _violation_text(v: Dict[str, Any]) -> str:
    c = v["check"]
    ag = f" [{v['agent']}]" if v["agent"] else ""
    if c == "blind":
        return f"blind spot{ag}: {v['count']} {v['tool']} call(s) the hook never saw" + (" (approximate)" if v["approximate"] else "")
    if c == "uncovered":
        return f"uncovered tool{ag}: {v['tool']} ({v['count']} calls) is not covered by the installed hook"
    if c == "flagged":
        return f"unguarded call{ag}: {v['count']} x {v['tool']} that Kneepad would have stopped or asked about ({v['rule']})"
    if c == "unsupported":
        return f"unsupported{ag}: {v['count']} {v['tool']} call(s) the agent has no hook for"
    if c == "no-hook":
        return f"no hook installed{ag}: {v['count']} calls ran unchecked"
    return "no tool calls were found"


def _md(text: str, limit: int = 120) -> str:
    text = " ".join(str(text).split()).replace("`", "'").replace("|", "/")
    return text if len(text) <= limit else text[: limit - 3] + "..."


def render_markdown(rep: Dict[str, Any]) -> str:
    s = rep["summary"]
    pol = rep.get("policy") or {"fail_on": [], "passed": True, "violations": []}
    head = "FAILED" if (pol["fail_on"] and not pol["passed"]) else ("passed" if pol["fail_on"] else "report")
    out = [f"## Kneepad coverage: {head}", ""]
    if s["tool_calls"] == 0:
        out += ["No tool calls found in the transcripts that were read.", ""]
    else:
        out += ["| | |", "|---|---|",
                f"| Tool calls | {s['tool_calls']} |", f"| Seen by Kneepad | {s['seen_by_kneepad']} |",
                f"| Blind spots | {s['blind_spots']} |", f"| On tools the hook does not cover | {s['not_covered_by_hook']} |",
                f"| Edits the agent has no hook for | {s['unsupported_by_agent']} |",
                f"| Unguarded calls Kneepad would stop or ask about | {s['unguarded_that_kneepad_would_stop']} |", ""]
        out += ["| Agent | Calls | Seen | Blind | Uncovered | Hook | Matching |", "|---|---|---|---|---|---|---|"]
        for a, i in rep["agents"].items():
            out.append(f"| {a} | {i['tool_calls']} | {i['seen']} | {i['blind']} | {i['unhooked']} | "
                       f"{'installed' if i['hook_installed'] else '**none**'} | {'exact' if a == 'claude' else 'approximate'} |")
        out.append("")
    if pol["violations"]:
        out += ["### Policy violations", ""] + [f"- {_md(_violation_text(v), 300)}" for v in pol["violations"]] + [""]
    if rep["blind_spots"]:
        out += ["### Blind spots", ""] + [f"- `{_md(r['agent'] + ' ' + r['tool'], 40)}` {_md(r['what'])} (Kneepad would: {r['kneepad_would']})" for r in rep["blind_spots"]] + [""]
    if rep["flagged"]:
        out += ["### Unguarded calls Kneepad would have stopped or asked about", ""]
        out += [f"- **{r['kneepad_would']}** `{_md(r['tool'], 30)}` {_md(r['what'])} ({_md(','.join(r['rules']), 60)})" for r in rep["flagged"]] + [""]
    return "\n".join(out).rstrip() + "\n"


def _gh_escape(s: str, prop: bool = False) -> str:
    s = s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    if prop:
        s = s.replace(":", "%3A").replace(",", "%2C")
    return s


def render_github(rep: Dict[str, Any]) -> str:
    """GitHub Actions workflow commands: one annotation per violation, then the plain report."""
    lines = []
    pol = rep.get("policy") or {"violations": []}
    for v in pol["violations"]:
        lines.append(f"::error title={_gh_escape('Kneepad coverage: ' + v['check'], True)}::{_gh_escape(_violation_text(v))}")
    for r in rep["blind_spots"]:
        lines.append(f"::warning title={_gh_escape('Kneepad blind spot', True)}::{_gh_escape(r['agent'] + ' ' + r['tool'] + ': ' + r['what'])}")
    return "\n".join(lines) + ("\n" if lines else "")


def hook_matchers(agent: str, cwd: str) -> Tuple[List[str], bool]:
    """Matchers of the hook that applies to ``agent`` in ``cwd`` (user scope plus that folder's project scope)."""
    cwd = cwd or os.getcwd()
    try:
        if agent == "claude":
            from .installer import installed_matchers, settings_path
            found: List[str] = []
            for scope in ("user", "project"):
                found += installed_matchers(settings_path(scope, cwd))
            return found, bool(found)
        from .integrations import is_target_installed
        ok = any(is_target_installed(agent, scope, cwd) for scope in ("user", "project"))
        return ([".*"] if ok else []), ok
    except Exception:
        return [], False
