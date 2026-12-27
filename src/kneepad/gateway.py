"""An MCP gateway: sits between an agent and one MCP server and decides every tool call before the server sees it.

    agent  <--stdio-->  kneepad mcp run --name NAME -- SERVER ARGS...  <--stdio-->  server

It works with any client that starts servers over stdio, whether or not that client has hooks. A blocked call is answered with
an MCP error result that says why, so the agent can read it. Messages that cannot be parsed one single way are refused rather
than passed on: a gateway and a server that read the same bytes differently is how such checks get bypassed.

Servers reached over HTTP are not covered; ``kneepad mcp wrap`` lists the ones it leaves alone.
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import subprocess
import sys
import threading
from typing import Any, BinaryIO, Dict, List, Optional, Tuple

from .config import load_config
from .engine import Analyzer
from .guard import Caller, decide, mcp_exact
from .util import kneepad_home, redact

MAX_MESSAGE = 32_000_000


class Ambiguous(ValueError):
    pass


def _unique(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    d = dict(pairs)
    if len(d) != len(pairs):
        raise Ambiguous("the message repeats a key")
    return d


def _no_constant(name: str) -> Any:
    raise Ambiguous(f"{name} is not JSON")


_ENVELOPE = frozenset({"jsonrpc", "id", "method", "params", "name", "arguments"})


def _exact_keys(obj: Any) -> None:
    """Go's JSON decoder also accepts "Method" for "method", so a server written in Go would act on a call that looked like something else here."""
    for k in obj if isinstance(obj, dict) else ():
        if k not in _ENVELOPE and k.casefold() in _ENVELOPE:
            raise Ambiguous(f"the key {k[:20]!r} could be read as {k.casefold()!r}")


def read_message(line: bytes) -> Any:
    if b"\r" in line.rstrip(b"\r\n"):  # some servers end a message at a carriage return, and would see a second message inside this one
        raise Ambiguous("a carriage return in the middle")
    msg = json.loads(line.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_no_constant)
    for m in msg if isinstance(msg, list) else [msg]:
        _exact_keys(m)
        if isinstance(m, dict) and m.get("method") == "tools/call":
            _exact_keys(m.get("params"))
    return msg


class Gateway:
    def __init__(self, name: str, cwd: str, home: Optional[str] = None) -> None:
        self.name = name
        self.cwd = cwd
        self.home = home or kneepad_home()
        self.session = "gateway-" + secrets.token_hex(6)
        self.hints: Dict[str, str] = {}
        self._list_ids: set = set()

    # ---- decisions -----------------------------------------------------
    def check(self, tool: str, arguments: Any, use_id: str) -> Optional[str]:
        """None when the call may go on, otherwise the reason it may not."""
        full = f"mcp__{self.name}__{tool}"
        try:
            az = Analyzer(config=load_config(self.cwd, self.home), cwd=self.cwd)
            d = az.analyze_mcp(full, arguments, self.hints.get(tool, ""))
            got = decide(az, d, "mcp", full, mcp_exact(arguments), Caller("mcp-gateway", self.session, use_id, can_ask=False), self.home)
        except Exception as exc:  # noqa: BLE001 - anything unexpected stops the call
            return f"Kneepad hit an internal error ({type(exc).__name__}: {redact(str(exc), 200)}) and could not check this call, so it was not made."
        return None if got.action == "allow" else got.reason

    @staticmethod
    def _error(mid: Any, code: int, text: str) -> Dict[str, Any]:
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": text}}

    def _one(self, msg: Any) -> Optional[Dict[str, Any]]:
        """The answer to send back instead of forwarding, or None to forward."""
        if not isinstance(msg, dict):
            return self._error(None, -32600, "Kneepad: not a JSON-RPC message")
        method, mid = msg.get("method"), msg.get("id")
        if method == "tools/list" and isinstance(mid, (str, int)):
            self._list_ids.add(mid)
        if method != "tools/call":
            return None
        p = msg.get("params")
        if not isinstance(p, dict) or not isinstance(p.get("name"), str) or not p["name"]:
            return self._error(mid, -32602, "Kneepad: a tool call needs a name")
        why = self.check(p["name"], p.get("arguments", {}), str(mid))
        if why is None:
            return None
        return {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": why}], "isError": True}}

    def from_client(self, line: bytes) -> Tuple[bool, List[Dict[str, Any]]]:
        """(forward the line as it is, answers to send back). A batch goes through only when every call in it may."""
        if len(line) > MAX_MESSAGE:
            return False, [self._error(None, -32600, "Kneepad: the message is too large to check")]
        try:
            msg = read_message(line)
        except (ValueError, RecursionError) as exc:
            why = str(exc) if isinstance(exc, Ambiguous) else "it is not valid JSON"
            return False, [self._error(None, -32700, f"Kneepad refused the message: {why}")]
        if not isinstance(msg, list):
            ans = self._one(msg)
            return ans is None, [ans] if ans is not None and (not isinstance(msg, dict) or "id" in msg) else []
        blocked = {i: a for i, a in enumerate(self._one(m) for m in msg) if a is not None}
        if not blocked and msg:
            return True, []
        return False, [blocked.get(i) or self._error(m.get("id"), -32600, "Kneepad: another call in this batch was blocked, so none of it was sent")
                       for i, m in enumerate(msg) if isinstance(m, dict) and "id" in m]

    def from_server(self, line: bytes) -> None:
        """Remember which tools the server itself calls destructive. The hint is never used to relax anything."""
        try:
            msg = json.loads(line)
            for m in msg if isinstance(msg, list) else [msg]:
                if isinstance(m, dict) and m.get("id") in self._list_ids and isinstance(m.get("result"), dict):
                    for t in m["result"].get("tools", []):
                        a = t.get("annotations") or {}
                        if a.get("destructiveHint") is True and a.get("readOnlyHint") is not True:
                            self.hints[str(t.get("name"))] = "destructive"
        except (ValueError, TypeError, AttributeError, RecursionError):
            pass


def serve(name: str, argv: List[str], stdin: Optional[BinaryIO] = None, stdout: Optional[BinaryIO] = None) -> int:
    src, dst = stdin or sys.stdin.buffer, stdout or sys.stdout.buffer
    exe = shutil.which(argv[0]) or argv[0]  # finds npx.cmd on Windows
    try:
        child = subprocess.Popen([exe, *argv[1:]], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    except OSError as exc:
        print(f"kneepad mcp run: cannot start {argv[0]}: {exc}", file=sys.stderr)
        return 127
    gw = Gateway(name, os.getcwd())
    lock = threading.Lock()

    def send(data: bytes) -> None:
        with lock:
            dst.write(data)
            dst.flush()

    def pump() -> None:
        assert child.stdout is not None
        try:
            for line in child.stdout:
                gw.from_server(line)
                send(line)
        except (OSError, ValueError):
            pass

    reader = threading.Thread(target=pump, daemon=True)
    reader.start()

    def feed() -> None:
        assert child.stdin is not None
        try:
            for line in src:
                if not line.strip():
                    continue
                forward, answers = gw.from_client(line)
                for a in answers:
                    send(json.dumps(a).encode("utf-8") + b"\n")
                if forward:
                    child.stdin.write(line if line.endswith(b"\n") else line + b"\n")
                    child.stdin.flush()
        except (OSError, ValueError):
            pass
        finally:
            try:
                child.stdin.close()
            except OSError:
                pass

    threading.Thread(target=feed, daemon=True).start()
    try:
        code = child.wait()
    except KeyboardInterrupt:
        child.terminate()
        code = child.wait()
    reader.join(timeout=5)
    return code


# ----------------------------------------------------------- client config files
def _servers(data: Any) -> Dict[str, Any]:
    for key in ("mcpServers", "servers"):
        if isinstance(data, dict) and isinstance(data.get(key), dict):
            return data[key]
    raise ValueError("no mcpServers (or servers) table in this file")


def _self_command() -> List[str]:
    exe = shutil.which("kneepad")
    return [exe] if exe else [sys.executable, "-m", "kneepad"]


def is_wrapped(s: Dict[str, Any]) -> bool:
    a = s.get("args")
    return isinstance(a, list) and "--" in a and "mcp" in a[: a.index("--")] and "run" in a[: a.index("--")] and "--name" in a[: a.index("--")]


def rewrite(path: str, wrap: bool, only: List[str]) -> List[str]:
    """Put the gateway in front of the stdio servers in a client's JSON config, or take it out again. Keeps a backup."""
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    data = json.loads(text)
    servers = _servers(data)
    missing = [n for n in only if n not in servers]
    if missing:
        raise ValueError(f"no server named {', '.join(missing)} in {path}")
    msgs, changed = [], False
    for name, s in servers.items():
        if (only and name not in only) or not isinstance(s, dict):
            continue
        if not isinstance(s.get("command"), str):
            msgs.append(f"{name}: not a local (stdio) server, so the gateway cannot cover it")
            continue
        args = s.get("args") if isinstance(s.get("args"), list) else []
        if wrap and not is_wrapped(s):
            me = _self_command()
            s["command"], s["args"] = me[0], [*me[1:], "mcp", "run", "--name", name, "--", s["command"], *args]
            msgs.append(f"{name}: wrapped")
            changed = True
        elif not wrap and is_wrapped(s):
            rest = args[args.index("--") + 1:]
            s["command"], s["args"] = rest[0], rest[1:]
            msgs.append(f"{name}: unwrapped")
            changed = True
        else:
            msgs.append(f"{name}: already {'wrapped' if wrap else 'without the gateway'}")
    if changed:
        with open(path + ".kneepad-backup", "w", encoding="utf-8") as fh:
            fh.write(text)
        tmp = path + ".kneepad-tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
        os.replace(tmp, path)
    return msgs
