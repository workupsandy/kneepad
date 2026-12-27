"""What an MCP tool would do, judged by its name and arguments.

Kneepad already reads SQL, shell commands and local paths inside MCP calls. This module covers the rest: tools that act on a
remote system (a cloud API, a SaaS product, a database service) and are named by whoever wrote the server. A name that says it
destroys something is treated as risky even though nobody wrote a rule for that server.
"""

from __future__ import annotations

import fnmatch
import re
from typing import TYPE_CHECKING, List, Optional, Tuple

if TYPE_CHECKING:  # pragma: no cover
    from .engine import Analyzer

DESTRUCTIVE = frozenset({
    "delete", "del", "remove", "destroy", "drop", "truncate", "purge", "wipe", "terminate", "erase", "revoke", "uninstall", "deprovision",
    "decommission", "deactivate", "suspend", "reset", "flush", "nuke", "clear", "prune", "unpublish", "cancel", "refund", "rollback", "overwrite",
    "detach", "disable",
})
READS = frozenset({
    "get", "list", "read", "search", "find", "fetch", "describe", "show", "query", "view", "check", "status", "count", "browse", "lookup", "inspect",
    "explain", "validate", "analyze", "analyse", "screenshot", "tail", "logs", "log", "diff", "compare", "preview", "whoami", "ping", "help", "info",
    "stat", "tree", "head", "poll", "watch", "wait", "navigate", "scroll", "hover", "resolve", "summarize", "suggest", "docs", "schema", "snapshot",
    "estimate", "plan",
})
WRITES = frozenset({
    "create", "add", "update", "set", "write", "edit", "insert", "upsert", "send", "post", "put", "patch", "move", "rename", "copy", "upload", "merge",
    "deploy", "publish", "run", "execute", "exec", "invoke", "call", "start", "stop", "restart", "enable", "assign", "comment", "reply", "open", "close",
    "click", "type", "fill", "press", "select", "append", "apply", "import", "restore", "transfer", "grant", "approve", "schedule", "trigger",
})
# Taking these away loses nothing that matters, and agents do it all day.
MINOR = frozenset({"label", "labels", "comment", "reaction", "assignee", "assignees", "draft", "tab", "tabs", "breakpoint", "bookmark", "watcher",
                   "listener", "highlight", "selection", "cache", "cookie", "cookies", "filter", "filters", "observation", "observations", "todo",
                   "console", "marker", "reminder", "star", "reviewer", "reviewers", "input", "form", "notification", "notifications", "context"})
_LOCAL_SERVERS = re.compile(r"(?:^|[_-])(?:filesystem|fs|files?|local|desktop[_-]?commander|text[_-]?editor)(?:[_-]|$)")
_PATH_KEYS = frozenset({"path", "file_path", "filepath", "filename", "target_file", "paths", "file"})
_GRAPHQL_TOKEN = re.compile(r'(?s)\\"""|\\.|"""|"|\n|[^"\\\n]+|\\')
_CALLED = re.compile(r"(\w+)\s*([({])?")
_GRAPHQL_DELETE = re.compile(r"(?i)delete|destroy|remove|drop|wipe|purge|terminate")
_CLI_KEYS = frozenset({"command", "cmd", "cli_command", "shell_command", "bash_command", "aws_command", "kubectl_command"})
_CLI = re.compile(r"^\s*(?:sudo\s+)?(?:aws|gcloud|gsutil|bq|az|kubectl|helm|terraform|tofu|pulumi|railway|vercel|supabase|gh|glab|heroku|fly|flyctl|doctl|"
                  r"psql|mysql|mongosh|redis-cli|git|rm|docker|npx|npm)\s")


def words(name: str) -> List[str]:
    """`deleteProject`, `delete_project` and `delete-project` all give ["delete", "project"]."""
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name)
    return [w for w in re.split(r"[^A-Za-z0-9]+", spaced.lower()) if w]


def split_name(tool: str) -> Tuple[str, str]:
    """(server, tool) of `mcp__server__tool`. A name without that shape has no server."""
    parts = tool.split("__")
    if len(parts) >= 3 and parts[0].lower().startswith("mcp"):
        return "__".join(parts[1:-1]), parts[-1]
    if len(parts) == 2:
        return ("", parts[1]) if parts[0].lower() == "mcp" else (parts[0], parts[1])
    return "", tool


def kind(tool: str) -> str:
    """destructive, read, write or unknown."""
    ws = words(split_name(tool)[1])
    bad = [w for w in ws if w in DESTRUCTIVE]
    if bad:
        return "write" if set(ws) & MINOR else "destructive"
    if ws and ws[0] in READS:
        return "read"
    if set(ws) & WRITES:
        return "write"
    return "read" if set(ws) & READS else "unknown"


def is_cli_text(key: str, value: str) -> bool:
    return key in _CLI_KEYS and bool(_CLI.match(value))


def _listed(tool: str, patterns: List[str]) -> Optional[str]:
    low = tool.lower()
    return next((p for p in patterns if fnmatch.fnmatchcase(low, p.lower())), None)


def _without_strings(text: str) -> str:
    """GraphQL text without its string literals. One pass over the tokens, because the text comes from whoever wrote the call."""
    out, inside = [], ""
    for m in _GRAPHQL_TOKEN.finditer(text):
        t = m.group()
        if not inside:
            if t in ('"', '"""'):
                inside = t
            else:
                out.append(t)
        elif t == inside or (inside == '"' and t in ("\n", '"""')):
            inside = ""
            out.append(" ")
    return text if inside else "".join(out)  # a string that never ends hides nothing


def _graphql_delete(text: str) -> bool:
    text = _without_strings(text)
    i = text.find("mutation")
    return i >= 0 and any(m.group(2) and len(m.group(1)) < 200 and _GRAPHQL_DELETE.search(m.group(1)) for m in _CALLED.finditer(text, i))


def _destroys(tool: str, strings: List[Tuple[str, str]]) -> str:
    if kind(tool) == "destructive":
        return "the tool's name"
    for k, v in strings:
        key = k.split(".")[-1].lower()
        if key in ("method", "http_method") and v.strip().upper() == "DELETE":
            return "an HTTP DELETE request"
        if len(v) < 200_000 and _graphql_delete(v):
            return "a GraphQL delete mutation"
        if key in ("action", "operation", "op") and len(v) < 80:
            ws = words(v)
            if ws and ws[0] in DESTRUCTIVE and not set(ws) & MINOR:
                return f"{key} = {v}"
    return ""


def check(az: "Analyzer", tool: str, strings: List[Tuple[str, str]], hint: str = "") -> None:
    """Apply the [mcp] lists, then judge the tool. ``hint`` is the server's own destructiveHint; it can only make things stricter."""
    p = _listed(tool, az.cfg.mcp_deny)
    if p:
        az.emit("mcp-policy-deny", f"{tool} (matches {p})")
        return
    p = _listed(tool, az.cfg.mcp_ask)
    if p:
        az.emit("mcp-policy-ask", f"{tool} (matches {p})")
        return
    if _listed(tool, az.cfg.mcp_allow):
        return
    server, _name = split_name(tool)
    why = _destroys(tool, strings)
    paths = [v for k, v in strings if k.split(".")[-1].split("[")[0].lower() in _PATH_KEYS and v]
    if why and _LOCAL_SERVERS.search(server.lower()) and paths:
        # A local file tool: the path was judged already, so all that is left is the safety copy `rm` would get.
        az._copy_first([az._abs(az._tilde(v)) for v in paths[:50]], recursive=True)
        return
    if why or hint == "destructive":
        shown = ", ".join(f"{k}={v}" for k, v in strings[:4])
        az.emit("mcp-destructive-tool", f"{tool}: {why or 'its server marks it as destructive'} ({shown})"[:200])
        return
    if az.cfg.mcp_unknown != "allow" and kind(tool) == "unknown":
        az.emit("mcp-unknown-tool", tool)
        if az.cfg.mcp_unknown == "deny":
            az.findings[-1].action = "deny"
