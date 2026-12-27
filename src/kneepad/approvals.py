"""Approvals: a person's yes to one exact action, for a short time, on one machine.

An agent that cannot show a prompt (Codex, Cursor, Gemini, Cline, a CI job) used to have only one answer to a risky command:
no. An approval gives it a second one without opening a hole. What a person approves is a fingerprint of

* the exact command or tool call, byte for byte, and the contents of any script or SQL file it runs;
* where: the directory, the repository, the machine (or the CI job's repository and commit) and the user;
* which production system it would touch, which rules it broke, and which policy was in force.

Change any of these and the approval does not apply. It works once by default and expires.

There are two ways to give one. ``kneepad approve ID`` in a terminal on the same machine records it with this install's key.
``kneepad approve ID --key FILE`` signs it with an approver's private key, which can live on another machine; a policy can
require that kind. The hook refuses both commands when an agent runs them, but a program that already runs as you outside the
hook could imitate the first. It cannot imitate the second.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import time
from typing import Any, Dict, List, Optional, Tuple

from . import signing
from .audit import AuditLog, canonical
from .config import Config
from .util import ensure_private_dir

DOMAIN = "kneepad-approval-v1"
TOKEN_PREFIX = "kpa1."
REQUEST_TTL = 24 * 3600
MAX_USES = 20
_BIN = getattr(os, "O_BINARY", 0)


class ApprovalError(ValueError):
    pass


def fingerprint(subject: Dict[str, Any]) -> str:
    return hashlib.sha256(canonical(subject).encode("ascii")).hexdigest()


def _iso(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


class ApprovalStore:
    def __init__(self, home: str, cfg: Config) -> None:
        self.home = home
        self.cfg = cfg
        self.root = os.path.join(home, "approvals")
        self.log = AuditLog(home)

    # ---- storage -------------------------------------------------------
    def _path(self, *parts: str) -> str:
        return os.path.join(self.root, *parts)

    def _write(self, kind: str, name: str, data: Dict[str, Any]) -> None:
        ensure_private_dir(self.home)
        ensure_private_dir(self._path(kind))
        tmp = self._path(kind, f".{name}.{os.getpid()}.{secrets.token_hex(4)}")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _BIN, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as fh:
            fh.write(canonical({**data, "mac": self._mac(kind, data)}))
        os.replace(tmp, self._path(kind, name + ".json"))

    def _mac(self, kind: str, data: Dict[str, Any]) -> str:
        return hmac.new(self.log.ensure_key(), f"approvals/{kind}\n{canonical(data)}".encode("ascii"), hashlib.sha256).hexdigest()

    def _load(self, kind: str, name: str) -> Optional[Dict[str, Any]]:
        """A record written by this install, or None when it is missing, edited or copied from elsewhere."""
        try:
            with open(self._path(kind, name + ".json"), encoding="ascii") as fh:
                data = json.loads(fh.read(1_000_000))
            mac = data.pop("mac")
        except (OSError, ValueError, KeyError, AttributeError):
            return None
        return data if isinstance(mac, str) and hmac.compare_digest(mac, self._mac(kind, data)) else None

    def _names(self, kind: str) -> List[str]:
        try:
            return sorted(n[:-5] for n in os.listdir(self._path(kind)) if n.endswith(".json") and not n.startswith("."))
        except OSError:
            return []

    def _collect_garbage(self, now: float) -> None:
        for kind in ("requests", "grants", "used"):
            for n in self._names(kind):
                d = self._load(kind, n)
                if d is not None and d.get("expires", 0) + (0 if kind == "requests" else 86400) < now:
                    try:
                        os.unlink(self._path(kind, n + ".json"))
                    except OSError:
                        pass

    # ---- requests ------------------------------------------------------
    def request(self, subject: Dict[str, Any], shown: Dict[str, Any]) -> Tuple[str, bool]:
        """Record that approval is needed. Returns (request id, whether it is new). ``shown`` must already be redacted."""
        fp = fingerprint(subject)
        rid, now = fp[:12], time.time()
        old = self._load("requests", rid)
        if old is not None and old["expires"] > now and old["fingerprint"] == fp:
            return rid, False
        self._collect_garbage(now)
        self._write("requests", rid, {"id": rid, "fingerprint": fp, "created": int(now), "expires": int(now + REQUEST_TTL),
                                      "device": subject["device"], "shown": shown})
        return rid, True

    def get_request(self, rid: str) -> Dict[str, Any]:
        if not re.fullmatch(r"[0-9a-f]{12}", rid):
            raise ApprovalError("an approval id is 12 characters, as printed when the action was stopped")
        r = self._load("requests", rid)
        if r is None:
            raise ApprovalError(f"no open request {rid} on this machine")
        if r["expires"] < time.time():
            raise ApprovalError(f"request {rid} has expired; let the agent try again to open a new one")
        return r

    def pending(self) -> List[Dict[str, Any]]:
        now = time.time()
        rows = [self._load("requests", n) for n in self._names("requests")]
        return [r for r in rows if r is not None and r["expires"] > now]

    # ---- granting ------------------------------------------------------
    def _limit(self, minutes: float) -> float:
        top = float(self.cfg.approvals["max_minutes"])
        if minutes <= 0:
            raise ApprovalError("--minutes must be more than 0")
        if minutes > top:
            raise ApprovalError(f"approvals can last at most {top:g} minutes here")
        return minutes

    def _check_uses(self, uses: int) -> int:
        if not isinstance(uses, int) or isinstance(uses, bool) or not 1 <= uses <= MAX_USES:
            raise ApprovalError(f"an approval can be used 1 to {MAX_USES} times")
        return uses

    def approve(self, rid: str, approver: str, reason: str, minutes: float, uses: int = 1) -> Dict[str, Any]:
        if not self.cfg.approvals["allowed"]:
            raise ApprovalError("your policy does not allow approvals")
        if self.cfg.approvals["require_signed"]:
            raise ApprovalError("your policy accepts only signed approvals: kneepad approve ID --key FILE")
        r = self.get_request(rid)
        now = time.time()
        grant = {"fingerprint": r["fingerprint"], "id": rid, "approver": approver, "reason": reason[:500], "method": "local",
                 "granted": int(now), "expires": int(now + 60 * self._limit(minutes)), "uses": self._check_uses(uses), "nonce": secrets.token_hex(16)}
        self._write("grants", r["fingerprint"], grant)
        return grant

    def accept(self, token: str) -> Dict[str, Any]:
        """Check a signed approval and return it as a grant. Raises when any part of it does not hold."""
        if not self.cfg.approvals["allowed"]:
            raise ApprovalError("your policy does not allow approvals")
        t = token.strip()
        try:
            if not t.startswith(TOKEN_PREFIX):
                raise ValueError
            body_hex, sig = t[len(TOKEN_PREFIX):].split(".")
            raw = bytes.fromhex(body_hex)
            g = json.loads(raw)
            if canonical(g).encode("ascii") != raw or set(g) != {"fingerprint", "id", "approver", "reason", "granted", "expires", "uses", "nonce"}:
                raise ValueError
        except (ValueError, TypeError, AttributeError, RecursionError):
            raise ApprovalError("not a Kneepad approval") from None
        approvers = self.cfg.approvals["approvers"]
        pub = approvers.get(g["approver"]) if isinstance(approvers, dict) else None
        if pub is None:
            raise ApprovalError(f"{g['approver']!r} is not an approver this machine trusts")
        if not signing.verify(DOMAIN, signing.parse_public(pub), raw, sig):
            raise ApprovalError("the signature does not match the approver's key")
        if not all(isinstance(g[k], int) and not isinstance(g[k], bool) for k in ("granted", "expires")) or not re.fullmatch(r"[0-9a-f]{32}", str(g["nonce"])) \
                or not re.fullmatch(r"[0-9a-f]{64}", str(g["fingerprint"])):
            raise ApprovalError("not a Kneepad approval")
        self._check_uses(g["uses"])
        now = time.time()
        if g["expires"] <= now:
            raise ApprovalError(f"this approval expired at {_iso(g['expires'])}")
        if g["granted"] > now + 300 or g["expires"] - g["granted"] > 60 * float(self.cfg.approvals["max_minutes"]) + 1:
            raise ApprovalError("this approval lasts longer than the policy allows")
        return {**g, "method": "signed"}

    def store_signed(self, token: str) -> Dict[str, Any]:
        """Keep a signed approval for the agent's next try. The token itself is kept and checked again when used, so someone who
        has this machine's own key still cannot make one."""
        g = self.accept(token)
        self._write("grants", g["fingerprint"], {**g, "token": token.strip()})
        return g

    # ---- using ---------------------------------------------------------
    def _consume(self, g: Dict[str, Any]) -> bool:
        """Take one use. The marker is created with O_EXCL, so two processes can never share one."""
        ensure_private_dir(self._path("used"))
        for n in range(g["uses"]):
            name = f"{g['nonce']}-{n}"
            try:
                fd = os.open(self._path("used", name + ".json"), os.O_WRONLY | os.O_CREAT | os.O_EXCL | _BIN, 0o600)
            except FileExistsError:
                continue
            data = {"expires": g["expires"], "fingerprint": g["fingerprint"]}
            with os.fdopen(fd, "w", encoding="ascii") as fh:
                fh.write(canonical({**data, "mac": self._mac("used", data)}))
            return True
        return False

    def use(self, subject: Dict[str, Any], tokens: str = "") -> Optional[Dict[str, Any]]:
        """The approval that covers this exact action, with one use taken from it, or None."""
        if not self.cfg.approvals["allowed"]:
            return None
        fp = fingerprint(subject)
        found: List[Dict[str, Any]] = []
        g = self._load("grants", fp)
        if g is not None and g["method"] == "signed":
            tokens = f"{g.get('token', '')} {tokens}"
        elif g is not None and not self.cfg.approvals["require_signed"]:
            found.append(g)
        for t in tokens.replace(",", " ").split()[:20]:
            try:
                found.append(self.accept(t))
            except ApprovalError:
                continue
        for g in found:
            if g["fingerprint"] == fp and g["expires"] > time.time() and self._consume(g):
                return g
        return None

    # ---- break-glass ---------------------------------------------------
    def break_glass(self, scope: str, who: str, device: str, reason: str, minutes: float) -> Dict[str, Any]:
        a = self.cfg.approvals
        if not a["allowed"] or not a["break_glass"] or a["require_signed"]:
            raise ApprovalError("your policy does not allow break-glass on this machine")
        if len(reason.strip()) < 5:
            raise ApprovalError("say why, in a few words: --reason")
        now = time.time()
        g = {"id": secrets.token_hex(6), "scope": scope, "approver": who, "device": device, "reason": reason[:500], "granted": int(now),
             "expires": int(now + 60 * self._limit(minutes)), "method": "break-glass"}
        self._write("grants", "break-glass", g)
        return g

    def end_break_glass(self) -> bool:
        try:
            os.unlink(self._path("grants", "break-glass.json"))
            return True
        except OSError:
            return False

    def active_break_glass(self, cwd: str, who: str, device: str) -> Optional[Dict[str, Any]]:
        g = self._load("grants", "break-glass")
        a = self.cfg.approvals
        if g is None or g["expires"] <= time.time() or not a["allowed"] or not a["break_glass"] or a["require_signed"]:
            return None
        here, scope = os.path.realpath(cwd), g["scope"]
        inside = here == scope or here.startswith(scope.rstrip(os.sep) + os.sep)
        return g if inside and g["approver"] == who and g["device"] == device else None


def make_token(request: Dict[str, Any], seed: bytes, approver: str, reason: str, minutes: float, uses: int = 1) -> str:
    """Sign an approval for a request. Works on any machine that has the request (as JSON) and the approver's key."""
    now = int(time.time())
    body = {"fingerprint": request["fingerprint"], "id": request["id"], "approver": approver, "reason": reason[:500], "granted": now,
            "expires": now + int(60 * minutes), "uses": uses, "nonce": secrets.token_hex(16)}
    raw = canonical(body).encode("ascii")
    return f"{TOKEN_PREFIX}{raw.hex()}.{signing.sign(DOMAIN, seed, raw)}"
