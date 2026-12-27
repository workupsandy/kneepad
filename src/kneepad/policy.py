"""Signed, versioned policy bundles that a team can put on every machine.

A machine is *enrolled* when it trusts one or more public keys. From then on:

* only a bundle signed by enough of those keys is accepted, and only with a higher version than any seen before;
* the local ``config.toml`` may tighten the policy but not loosen it (unless the policy says otherwise);
* rules the policy lists as mandatory keep at least the action it gives them, whatever any config says;
* a missing, damaged or replayed bundle does not switch protection off: Kneepad falls back to the newest bundle in its
  history that still verifies, and failing that to its built-in rules with every local relaxation ignored.

Going back to an earlier policy means signing its contents again under a new version number (``kneepad policy rollback``),
so an old bundle that leaks or is replayed can never replace a newer one.

Where it lives: a system directory that needs administrator rights to change, or ``$KNEEPAD_HOME/policy`` for one user.
The second stops accidents and agents that go through the hook; anyone who can write to that user's home can remove it.
"""

from __future__ import annotations

import json
import os
import re
import sys
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from . import signing
from .rules import ACTION_RANK

DOMAIN = "kneepad-policy-v1"
SCHEMA = 1
MAX_BUNDLE = 1_000_000
_TS = "%Y-%m-%dT%H:%M:%SZ"
STRICT = ("ask", "deny")


class PolicyError(ValueError):
    pass


def system_dir() -> str:
    if sys.platform == "win32":
        return os.path.join(os.environ.get("ProgramData") or r"C:\ProgramData", "Kneepad", "policy")
    if sys.platform == "darwin":
        return "/Library/Application Support/Kneepad/policy"
    return "/etc/kneepad/policy"


@dataclass
class Policy:
    state: str = "none"  # none | active | expired | lockdown
    org: str = ""
    version: int = 0
    expires: str = ""
    keys: List[str] = field(default_factory=list)
    body: Dict[str, Any] = field(default_factory=dict)
    source: str = ""
    warnings: List[str] = field(default_factory=list)

    @property
    def enrolled(self) -> bool:
        return self.state != "none"

    @property
    def locked(self) -> bool:
        """True when the local config may only tighten."""
        return self.enrolled and not self.body.get("allow_local_relaxation", False)

    def label(self) -> str:
        return {"none": "none", "lockdown": f"{self.org or 'enrolled'}:lockdown"}.get(self.state, f"{self.org}:v{self.version}")


# ------------------------------------------------------------------ validation
def _is_str_list(v: Any) -> bool:
    return isinstance(v, list) and all(isinstance(x, str) for x in v)


def _is_url(v: Any) -> bool:
    return isinstance(v, str) and (v == "" or bool(re.match(r"https://[^\s/]|http://(?:localhost|127\.0\.0\.1)[:/]", v)))


def _is_bool(v: Any) -> bool:
    return isinstance(v, bool)


def _is_count(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def _is_actions(allowed: Tuple[str, ...]):
    return lambda v: isinstance(v, dict) and all(isinstance(k, str) and a in allowed for k, a in v.items())


def _is_approvers(v: Any) -> bool:
    if not isinstance(v, dict):
        return False
    try:
        return all(isinstance(k, str) and bool(signing.parse_public(p)) for k, p in v.items())
    except (signing.BadKey, AttributeError):
        return False


APPROVAL_KEYS = {"allowed": _is_bool, "require_signed": _is_bool, "max_minutes": _is_count, "approvers": _is_approvers,
                 "break_glass": _is_bool, "webhook": _is_url, "webhook_format": lambda v: v in ("json", "slack")}
AUDIT_KEYS = {"log_all": _is_bool, "retention_days": _is_count, "webhook": _is_url}
MCP_KEYS = {"allow": _is_str_list, "ask": _is_str_list, "deny": _is_str_list, "unknown": lambda v: v in ("allow", "ask", "deny")}


def _table(spec: Dict[str, Any]):
    return lambda v: isinstance(v, dict) and all(k in spec and spec[k](x) for k, x in v.items())


def _regexes(v: Any) -> bool:
    if not _is_str_list(v):
        return False
    try:
        for x in v:
            re.compile(x)
    except re.error:
        return False
    return True


POLICY_KEYS = {
    "mode": lambda v: v in ("enforce", "monitor"),
    "allow_local_relaxation": _is_bool,
    "mandatory": _is_actions(STRICT),
    "action_overrides": _is_actions(("allow", "ask", "deny")),
    "disable_rules": _is_str_list, "allow_patterns": _regexes, "allow_write_paths": _is_str_list, "ignore_dirs": _is_str_list,
    "protected_paths": _is_str_list, "protected_branches": _is_str_list, "prod_markers": _regexes, "packs": _is_str_list,
    "production": lambda v: v in ("off", "ask", "deny"),
    "approvals": _table(APPROVAL_KEYS), "audit": _table(AUDIT_KEYS), "mcp": _table(MCP_KEYS),
}
PAYLOAD_KEYS = {"schema", "org", "version", "issued", "expires", "note", "policy", "trust"}


def validate_payload(p: Any) -> List[str]:
    """Errors in a decoded payload. An unknown key is an error: silently skipping a rule its author thinks is enforced is worse
    than keeping the previous policy."""
    if not isinstance(p, dict):
        return ["the payload is not an object"]
    errs = [f"unknown key {k!r}" for k in p if k not in PAYLOAD_KEYS]
    if p.get("schema") != SCHEMA:
        errs.append(f"schema must be {SCHEMA}")
    if not isinstance(p.get("org"), str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", p["org"]):
        errs.append("org must be 1 to 64 letters, digits, dots, dashes or underscores")
    if not _is_count(p.get("version")) or p["version"] < 1:
        errs.append("version must be a whole number from 1 up")
    for k in ("issued", "expires"):
        if p.get(k) is not None and _parse_ts(p[k]) is None:
            errs.append(f"{k} must look like 2026-12-31T00:00:00Z")
    if "note" in p and not isinstance(p["note"], str):
        errs.append("note must be text")
    body = p.get("policy")
    if not isinstance(body, dict):
        return errs + ["policy must be a table"]
    for k, v in body.items():
        if k not in POLICY_KEYS:
            errs.append(f"unknown policy key {k!r}")
        elif not POLICY_KEYS[k](v):
            errs.append(f"policy.{k} has an invalid value")
    if "trust" in p:
        errs += _validate_trust(p["trust"])
    return errs


def _validate_trust(t: Any) -> List[str]:
    if not isinstance(t, dict) or set(t) - {"keys", "threshold"} or not _is_str_list(t.get("keys")) or not t["keys"]:
        return ["trust needs a list of public keys"]
    try:
        n = len({signing.parse_public(k) for k in t["keys"]})
    except signing.BadKey as exc:
        return [f"trust: {exc}"]
    th = t.get("threshold", 1)
    return [] if _is_count(th) and 1 <= th <= n else ["trust.threshold must be between 1 and the number of keys"]


def _parse_ts(v: Any) -> Optional[datetime]:
    try:
        return datetime.strptime(v, _TS).replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def timestamp(days: float = 0) -> str:
    return (datetime.now(timezone.utc) + timedelta(days=days)).strftime(_TS)


# --------------------------------------------------------------------- bundles
def make_bundle(payload: Dict[str, Any], seeds: List[bytes]) -> str:
    errs = validate_payload(payload)
    if errs:
        raise PolicyError("; ".join(errs))
    if not seeds:
        raise PolicyError("at least one private key is needed")
    text = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    sigs = [{"key": signing.key_id(signing.ed25519.public_key(s)), "sig": signing.sign(DOMAIN, s, text.encode("ascii"))} for s in seeds]
    return json.dumps({"kneepad_policy": SCHEMA, "payload": text, "signatures": sigs}, indent=2) + "\n"


def open_bundle(text: str, trust: Dict[str, Any]) -> Tuple[Dict[str, Any], List[str]]:
    """Verify a bundle against ``trust`` and return (payload, ids of the keys that signed it)."""
    if len(text) > MAX_BUNDLE:
        raise PolicyError("the bundle is too large")
    try:
        outer = json.loads(text)
        body, sigs = outer["payload"], outer["signatures"]
        if not isinstance(body, str) or not isinstance(sigs, list):
            raise TypeError
        raw = body.encode("ascii")
    except (ValueError, KeyError, TypeError, RecursionError):
        raise PolicyError("not a Kneepad policy bundle") from None
    keys = {signing.key_id(signing.parse_public(k)): signing.parse_public(k) for k in trust["keys"]}
    good = []
    for s in sigs[:32]:
        kid = s.get("key") if isinstance(s, dict) else None
        if isinstance(kid, str) and kid in keys and kid not in good and signing.verify(DOMAIN, keys[kid], raw, s.get("sig", "")):
            good.append(kid)
    need = int(trust.get("threshold", 1))
    if len(good) < need:
        raise PolicyError(f"{len(good)} of the {need} signature(s) needed from trusted keys are valid")
    try:
        payload = json.loads(body)
    except (ValueError, RecursionError):
        raise PolicyError("the signed payload is not JSON") from None
    errs = validate_payload(payload)
    if errs:
        raise PolicyError("signed, but not usable by this version of Kneepad: " + "; ".join(errs[:5]))
    if payload["org"] != trust["org"]:
        raise PolicyError(f"signed for {payload['org']!r}, but this machine is enrolled with {trust['org']!r}")
    return payload, good


# --------------------------------------------------------------- one directory
def _read(path: str) -> Optional[str]:
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read(MAX_BUNDLE + 1)
    except (OSError, UnicodeDecodeError):
        return None


def _write(path: str, text: str, system: bool) -> None:
    d = os.path.dirname(path)
    os.makedirs(d, mode=0o755 if system else 0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".tmp-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        if system and os.name == "posix":
            os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _payload_text(bundle: str) -> str:
    try:
        v = json.loads(bundle)["payload"]
        return v if isinstance(v, str) else ""
    except (ValueError, KeyError, TypeError, RecursionError):
        return ""


class PolicyDir:
    def __init__(self, path: str, system: bool = False) -> None:
        self.path = path
        self.system = system

    def _p(self, *parts: str) -> str:
        return os.path.join(self.path, *parts)

    def trust(self) -> Optional[Dict[str, Any]]:
        try:
            t = json.loads(_read(self._p("trust.json")) or "")
            if isinstance(t.get("org"), str) and not _validate_trust({k: t[k] for k in ("keys", "threshold") if k in t}):
                return t
        except (ValueError, AttributeError):
            pass
        return None

    def high_water(self) -> int:
        """The highest version ever installed, from the state file and from history, whichever is higher."""
        best = 0
        try:
            v = json.loads(_read(self._p("state.json")) or "{}").get("high_water", 0)
            best = v if _is_count(v) else 0
        except (ValueError, AttributeError):
            pass
        return max([best, *self.history()])

    def history(self) -> List[int]:
        try:
            names = os.listdir(self._p("history"))
        except OSError:
            return []
        return sorted(int(n[:-5]) for n in names if re.fullmatch(r"[1-9][0-9]{0,17}\.json", n))

    def used(self) -> bool:
        return os.path.lexists(self._p("trust.json")) or os.path.lexists(self._p("current.json")) or bool(self.history())

    def enroll(self, org: str, keys: List[str], threshold: int = 1, url: str = "") -> None:
        if self.used():
            raise PolicyError(f"already enrolled ({self.path}); run kneepad policy leave first")
        t = {"keys": [signing.PUBLIC_PREFIX + signing.load_public(k).hex() for k in keys], "threshold": threshold}
        errs = _validate_trust(t)
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", org):
            errs.append("org must be 1 to 64 letters, digits, dots, dashes or underscores")
        if not _is_url(url):
            errs.append("the policy URL must start with https://")
        if errs:
            raise PolicyError("; ".join(errs))
        if self.system and os.name == "nt":
            from . import winacl
            os.makedirs(self.path, exist_ok=True)
            if not winacl.lock_down(os.path.dirname(self.path)):
                raise PolicyError(f"could not limit changes in {os.path.dirname(self.path)} to administrators; run this from an elevated prompt")
        _write(self._p("trust.json"), json.dumps({"org": org, **t, "url": url}, indent=2) + "\n", self.system)

    def install(self, text: str) -> Tuple[Dict[str, Any], bool]:
        """Verify and activate a bundle. Returns (payload, changed)."""
        trust = self.trust()
        if trust is None:
            raise PolicyError("this machine is not enrolled; run kneepad policy enroll first")
        payload, _keys = open_bundle(text, trust)
        high = self.high_water()
        if payload["version"] < high:
            raise PolicyError(f"version {payload['version']} is older than version {high}, which this machine has already used. "
                              "To go back, sign the old contents as a new version: kneepad policy rollback")
        if payload["version"] == high:
            old = _read(self._p("history", f"{high}.json"))
            if old is not None and _payload_text(old) == _payload_text(text):
                _write(self._p("current.json"), text, self.system)
                return payload, False
            if old is not None:
                raise PolicyError(f"version {high} was already installed with different contents; use a higher version")
        exp = _parse_ts(payload.get("expires"))
        if exp is not None and exp < datetime.now(timezone.utc):
            raise PolicyError(f"this bundle expired on {payload['expires']}")
        _write(self._p("history", f"{payload['version']}.json"), text, self.system)
        _write(self._p("current.json"), text, self.system)
        _write(self._p("state.json"), json.dumps({"high_water": payload["version"]}) + "\n", self.system)
        if "trust" in payload:  # key rotation, authorised by the keys it replaces
            _write(self._p("trust.json"), json.dumps({"org": trust["org"], "url": trust.get("url", ""), **payload["trust"]}, indent=2) + "\n", self.system)
        return payload, True

    def _open_installed(self, text: Optional[str], trust: Dict[str, Any]) -> Tuple[Dict[str, Any], List[str]]:
        if text is None:
            raise PolicyError("no bundle is installed")
        return open_bundle(text, trust)

    def load(self) -> Policy:
        trust = self.trust()
        if trust is None:
            if not self.used():
                return Policy()
            return Policy("lockdown", source=self.path, warnings=[
                f"{self.path}: the enrolment record is missing or damaged, so local relaxations are ignored until it is repaired"])
        high = self.high_water()
        problem = ""
        try:
            now = _read(self._p("current.json"))
            payload, keys = self._open_installed(now, trust)
            first = _read(self._p("history", f"{payload['version']}.json"))
            if first is not None and _payload_text(first) not in ("", _payload_text(now or "")):
                raise PolicyError(f"version {payload['version']} is not the one that was installed under that number")
            if payload["version"] < high:
                raise PolicyError(f"version {payload['version']} is installed but version {high} has been used")
        except PolicyError as exc:
            problem = str(exc)
            payload, keys = {}, []
            for v in reversed(self.history()):
                try:
                    got, keys = open_bundle(_read(self._p("history", f"{v}.json")) or "", trust)
                except PolicyError:
                    continue
                if got["version"] == v:
                    payload = got
                    break
            if not payload:
                return Policy("lockdown", org=trust["org"], source=self.path, warnings=[
                    f"policy for {trust['org']}: {problem}; built-in rules apply and local relaxations are ignored"])
        pol = Policy("active", payload["org"], payload["version"], payload.get("expires") or "", keys, payload["policy"], self.path)
        if problem:
            pol.warnings.append(f"policy for {pol.org}: {problem}; using version {pol.version} from history")
        exp = _parse_ts(pol.expires)
        if exp is not None and exp < datetime.now(timezone.utc):
            pol.state = "expired"
            pol.warnings.append(f"policy {pol.org} v{pol.version} expired on {pol.expires}; it is still enforced. Ask for a new one")
        return pol


def user_dir(home: str) -> PolicyDir:
    return PolicyDir(os.path.join(home, "policy"))


def active_dir(home: str) -> PolicyDir:
    """The directory in force: the system one when this machine is enrolled there, otherwise the user's."""
    s = PolicyDir(system_dir(), system=True)
    return s if s.used() else user_dir(home)


def load_active(home: str) -> Policy:
    return active_dir(home).load()


def fetch(source: str) -> str:
    """Read a bundle from a file or an https URL."""
    if not re.match(r"[A-Za-z][A-Za-z0-9+.-]+://", source):
        text = _read(source)
        if text is None:
            raise PolicyError(f"cannot read {source}")
        return text
    if not _is_url(source):
        raise PolicyError("only https:// URLs are accepted")
    import urllib.request
    try:
        with urllib.request.urlopen(source, timeout=20) as r:
            if not _is_url(r.geturl()):
                raise PolicyError(f"redirected to {r.geturl()}, which is not https")
            return r.read(MAX_BUNDLE + 1).decode("utf-8")
    except (OSError, ValueError) as exc:
        if isinstance(exc, PolicyError):
            raise
        raise PolicyError(f"cannot download {source}: {exc}") from None


def floor(mandatory: Dict[str, str], rule_id: str, action: str) -> str:
    m = mandatory.get(rule_id)
    return m if m and ACTION_RANK[m] > ACTION_RANK[action] else action
