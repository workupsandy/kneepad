"""Outgoing webhooks: approval requests to a chat channel, audit entries to a log collector."""

from __future__ import annotations

import json
import os
from typing import Any, Dict, Optional

from .policy import _is_url


def post(url: str, body: bytes, content_type: str = "application/json", headers: Optional[Dict[str, str]] = None, timeout: float = 3) -> str:
    """Send ``body``. Returns an empty string on success, otherwise what went wrong. Never raises."""
    if not url or not _is_url(url):
        return "the URL must start with https://"
    import urllib.request
    try:
        req = urllib.request.Request(url, data=body, method="POST", headers={"Content-Type": content_type, "User-Agent": "kneepad", **(headers or {})})
        with urllib.request.build_opener(_NoRedirect()).open(req, timeout=timeout) as r:
            return "" if 200 <= r.status < 300 else f"HTTP {r.status}"
    except Exception as exc:  # noqa: BLE001 - a webhook must never change a decision
        # The exception text may quote the URL, and chat webhook URLs are secrets.
        return f"HTTP {exc.code}" if hasattr(exc, "code") else type(exc).__name__


def _NoRedirect():
    import urllib.request

    class Handler(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a: Any, **k: Any) -> None:
            return None  # a redirect could carry the entry somewhere the config never named

    return Handler()


def approval_message(rid: str, shown: Dict[str, Any], fmt: str) -> bytes:
    if fmt == "slack":
        lines = [f"*Kneepad: approval needed* on {shown.get('device', '')}", f"Agent: {shown.get('agent', '')}, user: {shown.get('user', '')}",
                 f"Where: {shown.get('where', '')}", "```" + str(shown.get("action", "")).replace("```", "'''")[:1500] + "```",
                 "Rules: " + ", ".join(shown.get("rules", [])), f"If it is a mistake: {shown.get('impact') or 'unknown'}",
                 f"To allow it once: `kneepad approve {rid}` in a terminal on that machine"]
        text = "\n".join(lines).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        return json.dumps({"text": text}).encode("utf-8")
    return json.dumps({"event": "approval_requested", "id": rid, **shown}).encode("utf-8")


def ship_headers() -> Dict[str, str]:
    """Credentials for the log collector come from the environment, never from a config file or the command line."""
    tok = os.environ.get("KNEEPAD_SHIP_TOKEN", "")
    return {"Authorization": tok if " " in tok else f"Bearer {tok}"} if tok else {}
