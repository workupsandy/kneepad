"""A tiny MCP server for the gateway tests: answers each line and writes down every tool call it receives."""

import json
import sys

TOOLS = [{"name": "list_items"}, {"name": "tidy", "annotations": {"destructiveHint": True}}, {"name": "delete_volume", "annotations": {"readOnlyHint": True}}, {"name": "query"}]

with open(sys.argv[1], "a", encoding="utf-8") as seen:
    for line in sys.stdin.buffer:
        msg = json.loads(line)
        for m in msg if isinstance(msg, list) else [msg]:
            if m.get("method") == "tools/call":
                seen.write(json.dumps(m["params"]) + "\n")
                seen.flush()
            if "id" in m:
                result = {"tools": TOOLS} if m["method"] == "tools/list" else {"content": [{"type": "text", "text": "done"}]}
                sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": result}) + "\n")
                sys.stdout.flush()
