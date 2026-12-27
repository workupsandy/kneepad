"""Configuration loading.

Layers, from most to least trusted:

* A signed team policy, when the machine is enrolled (see ``policy.py``). While one is in force the user config below can
  only tighten, exactly like a project config, unless the policy allows local relaxation.
* User config at ``$KNEEPAD_HOME/config.toml`` (default ``~/.kneepad/config.toml``).
  This is trusted. It may relax or disable rules.
* Project config at ``.kneepad.toml`` found by walking up from the working
  directory. A repository is untrusted input, because an agent works inside
  repositories it did not write. Project config can therefore only make Kneepad
  *stricter*. Any attempt to relax it is ignored and reported as a warning.
"""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

from . import policy as _policy
from .rules import ACTION_RANK, ACTIONS
from .util import kneepad_home

DEFAULT_IGNORE_DIRS = frozenset(
    {
        "node_modules", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".tox",
        ".venv", "venv", "dist", "build", ".next", ".nuxt", ".cache", ".gradle", ".parcel-cache",
        ".turbo", ".terraform", "coverage", ".eggs", ".sass-cache", ".angular",
    }
)

DEFAULT_PROD_MARKERS = [r"(?i)(?<![a-z0-9])(?:prod|production|prd)(?![a-z0-9])"]

USER_KEYS = {
    "mode", "disable_rules", "action_overrides", "allow_patterns", "protected_paths",
    "allow_write_paths", "prod_markers", "snapshot_max_mb", "snapshot_max_files",
    "snapshot_total_mb", "ignore_dirs", "protected_branches", "coverage_ledger",
    "packs", "production", "approvals", "audit", "mcp",
}
PROJECT_KEYS = {"protected_paths", "prod_markers", "escalate", "snapshot_max_mb", "protected_branches", "packs", "mcp", "production"}
# What a user config may still do while a team policy is in force: nothing here can make a decision weaker.
LOCKED_USER_KEYS = {"protected_paths", "prod_markers", "protected_branches", "packs", "snapshot_max_mb", "snapshot_max_files",
                    "production", "mcp", "action_overrides"}
ACTION_RANK_MODE = {"monitor": 0, "enforce": 1}
PRODUCTION_RANK = {"off": 0, "ask": 1, "deny": 2}


APPROVAL_DEFAULTS = {"allowed": True, "require_signed": False, "max_minutes": 60, "approvers": {}, "break_glass": True,
                     "webhook": "", "webhook_format": "json"}
AUDIT_DEFAULTS = {"log_all": False, "retention_days": 0, "webhook": ""}


@dataclass
class Config:
    mode: str = "enforce"
    disable_rules: Set[str] = field(default_factory=set)
    action_overrides: Dict[str, str] = field(default_factory=dict)
    escalations: Dict[str, str] = field(default_factory=dict)
    allow_patterns: List[str] = field(default_factory=list)
    protected_paths: List[str] = field(default_factory=list)
    allow_write_paths: List[str] = field(default_factory=list)
    prod_markers: List[str] = field(default_factory=lambda: list(DEFAULT_PROD_MARKERS))
    snapshot_max_mb: int = 200
    snapshot_max_files: int = 50000
    snapshot_total_mb: int = 2048
    ignore_dirs: Set[str] = field(default_factory=lambda: set(DEFAULT_IGNORE_DIRS))
    protected_branches: List[str] = field(default_factory=list)
    coverage_ledger: bool = True
    packs: List[str] = field(default_factory=list)
    production: str = "ask"  # what a change to a production system does when no other rule covers it: off, ask or deny
    mandatory: Dict[str, str] = field(default_factory=dict)  # from a signed policy: the least each rule may do
    policy: _policy.Policy = field(default_factory=_policy.Policy)
    approvals: Dict[str, object] = field(default_factory=lambda: dict(APPROVAL_DEFAULTS))
    audit: Dict[str, object] = field(default_factory=lambda: dict(AUDIT_DEFAULTS))
    mcp_allow: List[str] = field(default_factory=list)
    mcp_ask: List[str] = field(default_factory=list)
    mcp_deny: List[str] = field(default_factory=list)
    mcp_unknown: str = "allow"
    warnings: List[str] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)


def _read_toml(path: str, warnings: List[str]) -> Optional[dict]:
    try:
        with open(path, "rb") as fh:
            return tomllib.load(fh)
    except FileNotFoundError:
        return None
    except (tomllib.TOMLDecodeError, OSError, UnicodeDecodeError) as exc:
        warnings.append(f"{path}: could not be read ({exc}); ignored")
        return None


def _str_list(val, key: str, warnings: List[str], src: str) -> List[str]:
    if isinstance(val, list) and all(isinstance(x, str) for x in val):
        return list(val)
    warnings.append(f"{src}: {key} must be a list of strings; ignored")
    return []


def _apply_common(cfg: Config, data: dict, src: str, tighten_only: bool) -> None:
    """Keys that user and project configs share. With ``tighten_only`` anything that would weaken a decision is ignored."""
    if "packs" in data:
        cfg.packs.extend(x for x in _str_list(data["packs"], "packs", cfg.warnings, src) if x not in cfg.packs)
    if "production" in data:
        v = data["production"]
        if v not in PRODUCTION_RANK:
            cfg.warnings.append(f"{src}: production must be 'off', 'ask' or 'deny'; ignored")
        elif tighten_only and PRODUCTION_RANK[v] < PRODUCTION_RANK[cfg.production]:
            cfg.warnings.append(f"{src}: production = {v!r} would relax protection and is ignored")
        else:
            cfg.production = v
    if "mcp" in data:
        m = data["mcp"]
        if not _policy.POLICY_KEYS["mcp"](m):
            cfg.warnings.append(f"{src}: mcp must have only allow, ask, deny (lists of tool names) and unknown (allow, ask or deny); ignored")
            return
        cfg.mcp_ask.extend(m.get("ask", []))
        cfg.mcp_deny.extend(m.get("deny", []))
        unknown = m.get("unknown", cfg.mcp_unknown)
        if tighten_only and (m.get("allow") or ACTION_RANK[unknown] < ACTION_RANK[cfg.mcp_unknown]):
            cfg.warnings.append(f"{src}: the part of mcp that would relax protection is ignored")
        if not tighten_only:
            cfg.mcp_allow.extend(m.get("allow", []))
        if not tighten_only or ACTION_RANK[unknown] > ACTION_RANK[cfg.mcp_unknown]:
            cfg.mcp_unknown = unknown


def _apply_user(cfg: Config, data: dict, src: str) -> None:
    _apply_common(cfg, data, src, tighten_only=False)
    for key, valid in (("approvals", _policy.POLICY_KEYS["approvals"]), ("audit", _policy.POLICY_KEYS["audit"])):
        if key in data:
            if valid(data[key]):
                getattr(cfg, key).update(data[key])
            else:
                cfg.warnings.append(f"{src}: [{key}] has an unknown key or an invalid value; ignored")
    for key in data:
        if key not in USER_KEYS:
            cfg.warnings.append(f"{src}: unknown key {key!r} ignored")
    mode = data.get("mode")
    if mode is not None:
        if mode in ("enforce", "monitor"):
            cfg.mode = mode
        else:
            cfg.warnings.append(f"{src}: mode must be 'enforce' or 'monitor'; ignored")
    if "coverage_ledger" in data:
        if isinstance(data["coverage_ledger"], bool):
            cfg.coverage_ledger = data["coverage_ledger"]
        else:
            cfg.warnings.append(f"{src}: coverage_ledger must be true or false; ignored")
    if "disable_rules" in data:
        cfg.disable_rules |= set(_str_list(data["disable_rules"], "disable_rules", cfg.warnings, src))
    if "action_overrides" in data:
        ov = data["action_overrides"]
        if isinstance(ov, dict):
            for rid, act in ov.items():
                if act in ACTIONS:
                    cfg.action_overrides[rid] = act
                else:
                    cfg.warnings.append(f"{src}: action_overrides[{rid}] must be one of {ACTIONS}; ignored")
        else:
            cfg.warnings.append(f"{src}: action_overrides must be a table; ignored")
    for key in ("allow_patterns", "protected_paths", "allow_write_paths", "prod_markers", "protected_branches"):
        if key in data:
            vals = _str_list(data[key], key, cfg.warnings, src)
            if key == "prod_markers":
                cfg.prod_markers.extend(vals)
            else:
                getattr(cfg, key).extend(vals)
    for key in ("snapshot_max_mb", "snapshot_max_files", "snapshot_total_mb"):
        if key in data:
            v = data[key]
            if isinstance(v, int) and not isinstance(v, bool) and v >= 0:
                setattr(cfg, key, v)
            else:
                cfg.warnings.append(f"{src}: {key} must be a non-negative integer; ignored")
    if "ignore_dirs" in data:
        cfg.ignore_dirs |= set(_str_list(data["ignore_dirs"], "ignore_dirs", cfg.warnings, src))


def _apply_project(cfg: Config, data: dict, src: str) -> None:
    for key in data:
        if key not in PROJECT_KEYS:
            if key in USER_KEYS:
                cfg.warnings.append(
                    f"{src}: {key!r} would relax protection and is ignored. "
                    "Project config can only make Kneepad stricter; put relaxations in your user config."
                )
            else:
                cfg.warnings.append(f"{src}: unknown key {key!r} ignored")
    if "protected_paths" in data:
        cfg.protected_paths.extend(_str_list(data["protected_paths"], "protected_paths", cfg.warnings, src))
    if "prod_markers" in data:
        cfg.prod_markers.extend(_str_list(data["prod_markers"], "prod_markers", cfg.warnings, src))
    if "protected_branches" in data:
        cfg.protected_branches.extend(_str_list(data["protected_branches"], "protected_branches", cfg.warnings, src))
    if "escalate" in data:
        esc = data["escalate"]
        if isinstance(esc, dict):
            for rid, act in esc.items():
                if act in ("ask", "deny"):
                    cfg.escalations[rid] = act
                else:
                    cfg.warnings.append(f"{src}: escalate[{rid}] must be 'ask' or 'deny'; ignored")
        else:
            cfg.warnings.append(f"{src}: escalate must be a table; ignored")
    if "snapshot_max_mb" in data:
        v = data["snapshot_max_mb"]
        if isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= cfg.snapshot_max_mb:
            cfg.snapshot_max_mb = v
        else:
            cfg.warnings.append(f"{src}: snapshot_max_mb may only be lowered; ignored")
    _apply_common(cfg, data, src, tighten_only=True)


def _apply_locked_user(cfg: Config, data: dict, src: str) -> None:
    """A user config while a team policy is in force: keep what tightens, report the rest."""
    kept = {}
    for key, val in data.items():
        if key == "action_overrides" and isinstance(val, dict):
            for rid, act in val.items():
                if act in ("ask", "deny"):
                    cfg.escalations[rid] = act  # an escalation can only raise the rule's own action
                else:
                    cfg.warnings.append(f"{src}: action_overrides[{rid}] is ignored: {cfg.policy.label()} is in force")
        elif key in LOCKED_USER_KEYS:
            kept[key] = val
        elif key in USER_KEYS and val not in ("enforce", [], {}):
            cfg.warnings.append(f"{src}: {key!r} is ignored: the policy {cfg.policy.label()} is in force and local settings can only tighten it")
    mcp = kept.pop("mcp", None)
    prod = kept.pop("production", None)
    _apply_user(cfg, kept, src)
    _apply_common(cfg, {k: v for k, v in (("mcp", mcp), ("production", prod)) if v is not None}, src, tighten_only=True)


def _apply_policy(cfg: Config) -> None:
    """Policy settings, applied before the user and project configs so those can build on them."""
    b = cfg.policy.body
    cfg.warnings.extend(cfg.policy.warnings)
    cfg.mode = b.get("mode", "enforce")
    cfg.disable_rules |= set(b.get("disable_rules", []))
    cfg.action_overrides.update(b.get("action_overrides", {}))
    cfg.mandatory = dict(b.get("mandatory", {}))
    cfg.ignore_dirs |= set(b.get("ignore_dirs", []))
    for key in ("allow_patterns", "allow_write_paths", "protected_paths", "protected_branches", "prod_markers"):
        getattr(cfg, key).extend(b.get(key, []))
    cfg.approvals.update(b.get("approvals", {}))
    cfg.audit.update(b.get("audit", {}))
    _apply_common(cfg, {k: b[k] for k in ("packs", "production", "mcp") if k in b}, cfg.policy.label(), tighten_only=False)


def find_project_config(cwd: str) -> Optional[str]:
    d = os.path.abspath(cwd)
    while True:
        cand = os.path.join(d, ".kneepad.toml")
        if os.path.isfile(cand):
            return cand
        parent = os.path.dirname(d)
        if parent == d:
            return None
        d = parent


def load_config(cwd: Optional[str] = None, home: Optional[str] = None) -> Config:
    cfg = Config()
    base = home or kneepad_home()
    cfg.policy = _policy.load_active(base)
    if cfg.policy.enrolled:
        _apply_policy(cfg)
        cfg.sources.append(f"policy {cfg.policy.label()} ({cfg.policy.source})")
    user_path = os.path.join(base, "config.toml")
    data = _read_toml(user_path, cfg.warnings)
    if data is not None:
        (_apply_locked_user if cfg.policy.locked else _apply_user)(cfg, data, user_path)
        cfg.sources.append(user_path)
    env_mode = os.environ.get("KNEEPAD_MODE")
    if env_mode in ("enforce", "monitor"):
        if cfg.policy.locked and ACTION_RANK_MODE[env_mode] < ACTION_RANK_MODE[cfg.mode]:
            cfg.warnings.append(f"KNEEPAD_MODE={env_mode} is ignored: the policy {cfg.policy.label()} is in force")
        else:
            cfg.mode = env_mode
    proj = find_project_config(cwd or os.getcwd())
    if proj:
        pdata = _read_toml(proj, cfg.warnings)
        if pdata is not None:
            _apply_project(cfg, pdata, proj)
            cfg.sources.append(proj)
    return cfg


def stronger(a: str, b: str) -> str:
    return a if ACTION_RANK[a] >= ACTION_RANK[b] else b
