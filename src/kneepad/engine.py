"""The analysis engine: turns a command into a decision.

``Analyzer`` walks a script (recursively through ``bash -c``, ``$(...)``, ``eval``,
scripts it can read, ``ssh host cmd`` and friends), matches every simple command
against the footgun database and the code handlers, and produces a ``Decision``:
allow, ask or deny, plus the snapshots to take first.

Design rules:
* Never execute the command, and never connect to anything.
* Anything that cannot be analysed (too deep, too large, unreadable SQL file) is
  surfaced as a finding rather than silently allowed.
* Heuristics may over-ask. They must not over-allow where the cost is data loss.
"""

from __future__ import annotations

import base64
import binascii
import dataclasses
import fnmatch
import glob
import hashlib
import itertools
import ntpath
import os
import posixpath
import re
import sys
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Tuple

from . import braces, envaware, impact, mcptools, sqlscan, winshell
from .argvtools import INTERPRETERS, SHELLS, ParsedArgv, cmd_name, parse_argv, strip_wrappers
from .config import Config, stronger
from .policy import floor
from .rules import ACTION_RANK, Rule, load_default_rules, load_packs, match_argv, REGEX_INPUT_CAP
from .shellparse import MAX_DEPTH, MAX_SRC, RESERVED, Cmd, Word, is_assignment, iter_nested, parse
from .snapshots import SnapshotError, SnapshotPlan, estimate_size, git, git_toplevel, list_git_clean_paths
from .util import redact, kneepad_home, user_home

DOWNLOADERS = frozenset({"curl", "wget", "fetch", "aria2c", "http", "https", "xh"})
SQL_CLIENTS = frozenset({
    "psql", "mysql", "mariadb", "sqlite3", "sqlcmd", "cockroach", "clickhouse-client", "clickhouse",
    "snowsql", "duckdb", "usql", "pgcli", "mycli", "litecli", "sqlplus", "trino", "presto", "cqlsh",
    "beeline", "spark-sql", "isql", "bq",
})
MONGO_CLIENTS = frozenset({"mongosh", "mongo"})
REDIS_CLIENTS = frozenset({"redis-cli", "valkey-cli", "keydb-cli"})
# Glob names that match (nearly) everything in a directory: *, .*, ?*, .[a-z]*
_MATCH_ALL_GLOB = re.compile(r"^(?:\.?[*?]+|\.\[[^\]]+\]\*)$")
PROTECTED_BRANCHES = frozenset({"main", "master", "trunk", "production", "prod", "release"})
SYSTEM_PREFIXES = ("/bin", "/sbin", "/usr", "/etc", "/lib", "/lib32", "/lib64", "/boot", "/sys",
                   "/proc", "/dev", "/var/lib", "/var/log", "/var/spool", "/opt", "/srv",
                   # macOS
                   "/System", "/Library", "/Applications", "/var/db", "/var/root", "/cores", "/private/etc",
                   "/private/var/db", "/private/var/root")
# Git Bash, MSYS2, Cygwin and WSL expose Windows drives as /c, /mnt/c and so on.
_MSYS_DRIVE = re.compile(r"(?i)^/(?:mnt/|cygdrive/)?[a-z]/(windows|program files(?: \(x86\))?|programdata|\$recycle\.bin|system volume information)(?:/|$)")
_IFS_RE = re.compile(r"\$\{IFS\}|\$IFS(?![A-Za-z0-9_])")  # `rm${IFS}-rf${IFS}~`: bash splits an unquoted $IFS into a space
_WSL_PROFILE = re.compile(r"(?i)^/(?:mnt|cygdrive)/[a-z]/users(?:/[^/]+)?/?$")  # a whole Windows profile seen from WSL or Cygwin
_MSYS_ROOT = re.compile(r"(?i)^/(?:mnt/|cygdrive/)?[a-z]$")
CRED_DIRS = (".ssh", ".aws", ".gnupg", ".kube", ".azure", ".config/gcloud", ".docker", ".config/gh", "Library/Keychains")
CRED_FILE_RE = re.compile(r"^(id_[a-z0-9_]+|credentials|authorized_keys|config|config\.json|.*\.pem|.*\.key|hosts\.yml|.*\.keychain(?:-db)?|.*\.p12|.*\.pfx)$")
PROTECTED_HOME_DIRS = (".ssh", ".aws", ".gnupg", ".kube", ".kneepad", "Library/Keychains", "Library/LaunchAgents")
PROTECTED_HOME_FILES = (
    ".netrc", ".npmrc", ".pypirc", ".bashrc", ".bash_profile", ".profile", ".zshrc", ".zprofile",
    ".zshenv", ".gitconfig", ".docker/config.json", ".claude/settings.json",
    ".claude/settings.local.json", ".config/fish/config.fish",
)
def _chmod_is_tightening(mode: str) -> bool:
    """True when a chmod mode cannot make a file writable by group or others."""
    if re.fullmatch(r"[0-7]{3,4}", mode):
        m = mode[-3:]
        return (int(m[1]) & 2) == 0 and (int(m[2]) & 2) == 0
    parts = mode.split(",")
    for part in parts:
        mm = re.fullmatch(r"([ugoa]*)([-+=])([rwxXst]*)", part)
        if not mm:
            return False
        who, op, perms = mm.groups()
        if op in "+=" and "w" in perms and (who == "" or set(who) & set("goa")):
            return False
    return True


def _chmod_grants_group_other_read(mode: str) -> bool:
    """True when a chmod mode may leave group/other able to read or traverse.

    ``chmod 644 ~/.ssh/id_rsa`` is "tightening" only in the write sense; it
    still exposes a private key.  Symbolic modes that only remove rights
    (``go-rwx``, ``600``) do not grant anything.
    """
    if re.fullmatch(r"[0-7]{3,4}", mode):
        m = mode[-3:]
        return bool((int(m[1]) | int(m[2])) & 5)
    for part in mode.split(","):
        mm = re.fullmatch(r"([ugoa]*)([-+=])([rwxXst]*)", part)
        if not mm:
            return True
        who, op, perms = mm.groups()
        if op in "+=" and set(perms) & set("rxX") and (who == "" or set(who) & set("goa")):
            return True
    return False


_SHELL_VAR = re.compile(r"\$(?:([A-Za-z_][A-Za-z0-9_]*)|\{([A-Za-z_][A-Za-z0-9_]*)(:?\+)?)")
_SECRET_WORD = re.compile(r"SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY|CREDENTIAL")
_MEASURES = frozenset({"COUNT", "LIMIT", "LENGTH", "LEN", "SIZE", "BUDGET", "USAGE", "USED", "TTL"})
_TOKEN_KINDS = frozenset({"MAX", "MIN", "NUM", "N", "TOTAL", "INPUT", "OUTPUT", "PROMPT", "COMPLETION", "CONTEXT", "THINKING", "REASONING"})


def _is_secret_name(name: str) -> bool:
    """True for GITHUB_TOKEN and API_KEY, False for MAX_TOKENS, TOKEN_COUNT and TOKENIZERS_PARALLELISM, which are not secrets."""
    parts = [x for x in name.split("_") if not x.startswith("TOKENIZ")]
    if not _SECRET_WORD.search("_".join(parts)):
        return False
    if parts[-1] in _MEASURES:
        return False
    # A number of tokens: MAX_OUTPUT_TOKENS, TOKENS_PER_MINUTE. The plural matters: MAX_BOT_TOKEN is a credential.
    if "TOKENS" in parts and not _SECRET_WORD.search("_".join(x for x in parts if x != "TOKENS")):
        after = parts[parts.index("TOKENS") + 1:]
        return not (after[:1] == ["PER"] or (not after and _TOKEN_KINDS & set(parts)))
    return True


def _expands_a_secret(text: str) -> bool:
    """True when ``text`` expands a variable named like a secret. ``${NAME:+set}`` only tells whether it is set."""
    return any(not m.group(3) and _is_secret_name(m.group(1) or m.group(2)) for m in _SHELL_VAR.finditer(text))


# Logins that read the credential from stdin: command -> (subcommand words, the flag that says so).
_STDIN_LOGINS = {
    **{name: (["login"], "--password-stdin") for name in ("docker", "podman", "nerdctl", "buildah", "skopeo", "oras", "cosign")},
    "helm": (["registry", "login"], "--password-stdin"), "crane": (["auth", "login"], "--password-stdin"),
    "gh": (["auth", "login"], "--with-token"), "glab": (["auth", "login"], "--stdin"),
}
# MCP tool names. A tool that only creates, or a move or copy destination, puts something inside a directory it names.
_MCP_CHANGES = re.compile(r"write|delete|remove|move|rename|edit|create|append|copy")
_MCP_REPLACES = re.compile(r"write|delete|remove|move|rename|edit|append|copy|update|replace|sync|clear|reset|truncate")
_MCP_TAKES_AWAY = re.compile(r"delete|remove|move|rename")

HARMLESS_DEVICES = frozenset({"/dev/null", "/dev/zero", "/dev/full", "/dev/stdout", "/dev/stderr", "/dev/stdin",
                              "/dev/tty", "/dev/random", "/dev/urandom"})
# Only destructive infrastructure and data rules are escalated by a "production" marker.
PROD_FAMILIES = frozenset({"database", "kubernetes", "iac", "aws", "gcp", "azure", "digitalocean", "heroku", "fly",
                           "railway", "supabase", "vercel", "migrations", "docker", "mcp"})
ENV_EXAMPLE_SUFFIXES = (".example", ".sample", ".template", ".dist")
BLOCK_DEVICE_RE = re.compile(r"^/dev/(?:sd[a-z]|hd[a-z]|vd[a-z]|xvd[a-z]|nvme\d|mmcblk\d|disk\d|rdisk\d|loop\d|md\d|dm-\d)")
SAFE_FIND_PATTERNS = [
    r"\*\.(?:pyc|pyo|o|class|tmp|swp|swo|orig|rej|log)", r"\*~", r"__pycache__", r"\.DS_Store",
    r"node_modules", r"\*\.egg-info", r"\.pytest_cache", r"\.mypy_cache",
]
RUNNERS = {
    "bundle": {"exec"}, "poetry": {"run"}, "pipenv": {"run"}, "uv": {"run"}, "pdm": {"run"},
    "rye": {"run"}, "pipx": {"run"}, "pnpm": {"exec", "dlx"}, "yarn": {"exec", "dlx"}, "npm": {"exec"}, "bun": {"x"},
}
SQL_KIND_TO_RULE = {
    sqlscan.SQL_DROP_DATABASE: "sql-drop-database", sqlscan.SQL_DROP_TABLE: "sql-drop-table",
    sqlscan.SQL_TRUNCATE: "sql-truncate", sqlscan.SQL_DELETE_NO_WHERE: "sql-delete-no-where",
    sqlscan.SQL_UPDATE_NO_WHERE: "sql-update-no-where", sqlscan.SQL_DROP_COLUMN: "sql-drop-column",
    sqlscan.SQL_DROP_ROLE: "sql-drop-role",
}
MAX_SCRIPT_BYTES = 64 * 1024
_VAR_RE = re.compile(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))")
_STRING_LITERAL_RE = re.compile(
    r'"""(.*?)"""|\'\'\'(.*?)\'\'\'|"((?:[^"\\\n]|\\.)*)"|\'((?:[^\'\\\n]|\\.)*)\'', re.S
)
_CODE_RM_RE = re.compile(r"\brm\s+-[a-zA-Z]*[rR][a-zA-Z]*\s+(?:--\s+)?(?:/|~|\$HOME)(?:\s|['\"]|$|\*|/)")
# Recursive deletes in Python, Node and Ruby, with a literal path or the language's name for the home directory.
_CODE_DELETE_RE = re.compile(
    r"""\b(?:rmtree|rimraf(?:\.sync)?|rmSync|rmdirSync|removeSync|emptyDirSync|rm_rf|rm_r|remove_entry_secure)\(\s*(?:['"]([^'"\n]{1,400})['"]|"""
    r"""((?:os\.path\.expanduser|os\.path\.expandvars)\(\s*['"](?:~|\$HOME)['"]\s*\)|(?:pathlib\.)?Path\.home\(\)|(?:require\(['"]os['"]\)|os)\.homedir\(\)"""
    r"""|process\.env\.HOME|os\.environ(?:\[['"]HOME['"]\]|\.get\(['"]HOME['"]\))|Dir\.home|ENV\[['"]HOME['"]\])\s*[,)])""")
_SELF_APPROVE_RE = re.compile(r"""\bkneepad(?:-shell|\.exe|\.cli)?["',\s]+(?:approve|break-glass|policy["',\s]+(?:enroll|leave))\b""")
_TEXT_COMMANDS = frozenset({"echo", "printf", "grep", "egrep", "fgrep", "rg", "ag", "git", "gh", "glab", "cat", "sed", "awk", "gawk", "less", "more", "head", "tail",
                            "man", "ls", "curl", "wget", "jq", "say", "notify-send", "logger", "claude", "codex", "gemini"} | SHELLS)  # what shells run is judged by itself
_TMUX_RUN = frozenset({"new-session", "new", "new-window", "neww", "split-window", "splitw", "respawn-pane", "respawnp", "respawn-window", "send-keys", "send", "run-shell", "run",
                       "if-shell", "popup", "display-popup"})
_CODE_HOME_RE = re.compile(r"expanduser|homedir\(|Path\.home\(|Dir\.home|\bHOME\b|USERPROFILE")
_CODE_DECODE_RE = re.compile(r"""b(?:64|32|16)decode|decode_base64|unhexlify|fromhex\(|\batob\(|Buffer\.from\([^\n]{0,2000}?['"](?:base64|hex)['"]|decode64|codecs\.decode""")
_CODE_RUN_RE = re.compile(r"\b(?:os\.system|os\.popen|os\.exec\w*|subprocess|pty\.spawn|execSync|spawnSync|spawn|execFile|child_process|exec|eval|system|popen|Open3)\b")
_PRINTF_ESCAPE = re.compile(r"\\(?:x([0-9a-fA-F]{1,2})|0?([0-7]{1,3})|([ntr\\]))")


def _unescape(text: str) -> str:
    """What ``printf`` and ``echo -e`` print for the escapes that can spell a command."""
    def one(m: "re.Match[str]") -> str:
        if m.group(1):
            return chr(int(m.group(1), 16))
        return chr(int(m.group(2), 8) & 255) if m.group(2) else {"n": "\n", "t": "\t", "r": "\r", "\\": "\\"}[m.group(3)]
    return _PRINTF_ESCAPE.sub(one, text)


_OWN_API_RE = re.compile(r"\b(?:approve|store_signed|make_token|break_glass|enroll|prune|_consume|ensure_key)\(")
_OWN_DIR_RE = re.compile(r"\.kneepad(?![\w.-])")
_CODE_WRITE_RE = re.compile(
    r"""\bopen\([^\n]{0,300}?,\s*(?:mode\s*=\s*)?['"][rbt]*[wax+]|\b(?:write_text|write_bytes|writeFile|writeFileSync|appendFile|appendFileSync|unlink|unlinkSync"""
    r"""|remove|removeSync|rename|renameSync|replace|truncate|truncateSync|copyfile|copyFileSync|move|rmtree|rmSync|rm_rf)\(""")
_CODE_RMTREE_RE = re.compile(r"""(?:shutil\.rmtree|rimraf|fs\.rmSync|rmtree)\(\s*['"](/|~)['"]""")


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    action: str
    why: str
    safer: str
    recipe: str = ""
    detail: str = ""
    reversible: str = "no"
    refs: List[str] = field(default_factory=list)
    plan: Optional[SnapshotPlan] = None
    note: str = ""

    def to_dict(self) -> dict:
        return {
            "rule": self.rule_id, "title": self.title, "severity": self.severity, "action": self.action,
            "detail": self.detail, "why": self.why, "safer": self.safer, "recipe": self.recipe,
            "reversible": self.reversible, "refs": self.refs, "note": self.note,
            "snapshot": self.plan.kind if self.plan else None,
        }


@dataclass
class Decision:
    action: str = "allow"
    findings: List[Finding] = field(default_factory=list)
    plans: List[SnapshotPlan] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    mode: str = "enforce"
    commands: List[str] = field(default_factory=list)  # the simple commands found inside the text, after unwrapping
    inputs: Dict[str, str] = field(default_factory=dict)  # files the analysis read, with their SHA-256
    production: List[str] = field(default_factory=list)  # what says this targets production
    impact: str = ""  # reversible, costly or irreversible
    impact_reason: str = ""

    def to_dict(self) -> dict:
        return {
            "action": self.action, "mode": self.mode, "impact": self.impact, "production": self.production,
            "findings": [f.to_dict() for f in self.findings],
            "snapshots": [p.kind for p in self.plans], "notes": self.notes,
        }

    def reason(self, limit: int = 3) -> str:
        """Human-readable explanation shown to the user (ask) or to the agent (deny)."""
        top = [f for f in self.findings if f.action == self.action] or self.findings
        lines: List[str] = []
        for f in top[:limit]:
            lines.append(f"Kneepad [{f.severity}] {f.title} ({f.rule_id})")
            if f.detail:
                lines.append(f"  Matched: {redact(f.detail, 200)}")
            if f.note:
                lines.append(f"  Note: {f.note}")
            lines.append(f"  Why: {f.why}")
            lines.append(f"  Safer: {f.safer}")
            if f.recipe:
                lines.append(f"  Back up first: {f.recipe}")
        if self.impact:
            lines.append(f"  If it is a mistake: {self.impact}, {self.impact_reason}.")
        if len(top) > limit:
            lines.append(f"  (+{len(top) - limit} more findings. Run: kneepad check '<command>' for the full list.)")
        if self.action == "deny":
            lines.append("Blocked. If you are sure, run it yourself in a terminal. Do not retry or disguise the command.")
        return "\n".join(lines)


def _preview_flag(pa: ParsedArgv, flag: str, values: Tuple[str, ...] = ()) -> bool:
    """True if ``flag`` is on: bare, or ``flag=VALUE`` with a listed preview value, and never switched off again."""
    seen: List[str] = []
    for t in pa.tokens:
        if t == "--":
            break
        if t == flag or t.startswith(flag + "=") or t == "--no-" + flag[2:]:
            seen.append(t)
    allowed = {flag} | {f"{flag}={v}" for v in values}
    # Any off or unknown spelling anywhere (``=false``, ``=none``, ``--no-...``) means: do not treat it as a preview.
    return bool(seen) and all(t in allowed for t in seen)


# Options that take the next word as their value, so a flag written right after one is only text.
_GIT_PUSH_VALUE_OPTS = ("-o", "--push-option", "--repo", "--receive-pack", "--exec")
_HELM_VALUE_OPTS = ("--description",)


def _flag_used_as_value(pa: ParsedArgv, value_opts: Tuple[str, ...]) -> bool:
    return any(a in value_opts and b.startswith(("-n", "--dry-run")) for a, b in zip(pa.tokens, pa.tokens[1:]))


def _is_dry_run(pa: ParsedArgv) -> bool:
    """Commands whose own dry-run flag guarantees nothing is changed."""
    if pa.name == "git" and pa.pos[:1] == ["push"]:
        # git accepts shortened long options, so ``--no-dry`` also switches the preview off.
        if any(t.startswith("--no-d") for t in pa.tokens) or _flag_used_as_value(pa, _GIT_PUSH_VALUE_OPTS):
            return False
        return "-n" in pa.flags or _preview_flag(pa, "--dry-run")
    if pa.name == "helm" and pa.pos[:1] in (["uninstall"], ["delete"], ["un"], ["rollback"]):
        if _flag_used_as_value(pa, _HELM_VALUE_OPTS):
            return False
        return _preview_flag(pa, "--dry-run", ("true", "client", "server"))
    if pa.name == "aws":
        if pa.pos[:1] == ["s3"] and pa.pos[1:2] in (["rm"], ["mv"], ["sync"], ["cp"]):
            return _preview_flag(pa, "--dryrun")
        if pa.pos[:1] == ["ec2"]:
            return _preview_flag(pa, "--dry-run")
    return False


def _is_decoder(words: List[Word]) -> bool:
    """Commands whose output cannot be read off their input here: decoders, and the two filters used to scramble text."""
    name, args = cmd_name(words[0].text), [w.text for w in words[1:]]
    if name == "tr":
        return not any(re.fullmatch(r"-[a-zA-Z]*[ds][a-zA-Z]*", a) for a in args)
    if name in ("base64", "gbase64", "base32", "basenc"):
        return any(re.fullmatch(r"--d(?:e(?:c(?:o(?:d(?:e)?)?)?)?)?|-[a-zA-Z]*[dD][a-zA-Z]*", a) for a in args)
    if name == "xxd":
        return any(re.fullmatch(r"-r|-revert|-[a-z]*r[a-z]*", a) for a in args)
    if name == "openssl":
        return "-d" in args and bool({"enc", "base64"} & set(args) or any(a.startswith("-aes") for a in args))
    return name in ("uudecode", "rev")


class _PathSet:
    """Directories, for asking many times whether a path is one of them or lies below one."""

    def __init__(self, dirs: Iterable[str]) -> None:
        self.exact = frozenset(dirs)
        self.below = tuple(d + "/" for d in self.exact)

    def holds(self, p: str) -> bool:
        return p in self.exact or p.startswith(self.below)


class Analyzer:
    def __init__(
        self,
        rules: Optional[List[Rule]] = None,
        config: Optional[Config] = None,
        cwd: Optional[str] = None,
        env: Optional[Dict[str, str]] = None,
        home: Optional[str] = None,
        platform: Optional[str] = None,
    ) -> None:
        self.cfg = config or Config()
        self.rules = list(rules) if rules is not None else load_default_rules() + load_packs(self.cfg.packs, self.cfg.warnings)
        self.by_id: Dict[str, Rule] = {r.id: r for r in self.rules}
        self.plat = platform or sys.platform
        c0 = cwd or os.getcwd()
        h0 = home or user_home()
        # Windows-shaped paths are normalised with ntpath even when we run elsewhere (tests, WSL, Git Bash).
        # Lexical by path shape, never host os.path: on a Windows host
        # os.path.abspath('/var/x') becomes 'D:\\var\\x' and normpath
        # rewrites separators, so a darwin/linux-simulated analyser (CI)
        # could never match its own home/cwd against POSIX targets.
        self.cwd = ntpath.normpath(c0) if winshell.looks_windows(c0) else posixpath.normpath(
            c0 if posixpath.isabs(c0) else posixpath.join(os.getcwd().replace("\\", "/"), c0))
        self.start_cwd = self.cwd
        self.home = ntpath.normpath(h0) if winshell.looks_windows(h0) else posixpath.normpath(h0)
        self.env = dict(env) if env is not None else dict(os.environ)
        self._dsl = [r for r in self.rules if not r.virtual and "raw_regex" not in r.match and r.family != "windows"]
        self._win_dsl = [r for r in self.rules if not r.virtual and "raw_regex" not in r.match and r.family == "windows"]
        self._raw = [r for r in self.rules if not r.virtual and "raw_regex" in r.match]
        # Which rules can apply to a command name, so a long pipeline does not test every rule against every command.
        self._dsl_by_cmd: Dict[str, List[int]] = {}
        self._dsl_by_re: List[int] = []
        for i, r in enumerate(self._dsl):
            if "cmd" in r.match:
                for name in r.match["cmd"]:
                    self._dsl_by_cmd.setdefault(name, []).append(i)
            else:
                self._dsl_by_re.append(i)
        home = self._unpriv(self.home)
        self._sys_paths = _PathSet(self._ci(p) for p in SYSTEM_PREFIXES)
        self._cred_paths = _PathSet(self._ci(posixpath.join(home, d)) for d in CRED_DIRS)
        self._protected_dirs = [(rel, _PathSet([self._ci(posixpath.join(home, rel))])) for rel in PROTECTED_HOME_DIRS]
        self._protected_files = {self._ci(posixpath.join(home, rel)): rel for rel in PROTECTED_HOME_FILES}
        self._reset()

    # ------------------------------------------------------------------ state
    def _reset(self) -> None:
        self.findings: List[Finding] = []
        self.notes: List[str] = []
        self.vars: Dict[str, str] = {}
        self._script_depth = 0
        self._seen: set = set()
        self._follow_cd = True
        self._cd_moved = False
        self._db_texts: List[str] = []
        self._decode_depth = 0
        # Files written by a downloader earlier in this same command. Executing
        # one later in the command is curl|sh with an extra step, not a script
        # anyone has read.
        self._downloaded: set = set()
        self._decoded: set = set()
        self.contexts: Dict[str, str] = {}
        # Resolved directories. Nothing runs during an analysis, so a directory resolves the same way throughout one; the
        # next analysis starts empty and sees any link made in between.
        self._real_dirs: Dict[str, str] = {}
        self._rules_seen: Dict[str, List[Rule]] = {}
        self._own_state = _PathSet([self._ci(self._unpriv(kneepad_home()))])
        self.commands: List[str] = []
        self.inputs: Dict[str, str] = {}
        self.production: List[str] = []

    def _rules_for(self, name: str) -> List[Rule]:
        """The argv rules that can match a command called ``name``, in database order."""
        got = self._rules_seen.get(name)
        if got is None:
            hits = set(self._dsl_by_cmd.get(name, ()))
            hits.update(i for i in self._dsl_by_re if re.fullmatch(self._dsl[i].match["cmd_re"], name))
            got = self._rules_seen[name] = [self._dsl[i] for i in sorted(hits)]
        return got

    def emit(self, rule_id: str, detail: str = "", plan: Optional[SnapshotPlan] = None, note: str = "") -> None:
        r = self.by_id[rule_id]
        if rule_id in self.cfg.disable_rules and not r.no_override and rule_id not in self.cfg.mandatory:
            return
        if self._script_depth > 0 and (r.severity in ("low", "medium") or plan is not None):
            self.notes.append(f"{rule_id} inside a followed script was not enforced (only high and critical findings are)")
            return
        action = r.action
        ov = self.cfg.action_overrides.get(rule_id)
        if ov and not r.no_override:
            action = ov
        esc = self.cfg.escalations.get(rule_id)
        if esc:
            action = stronger(action, esc)
        action = floor(self.cfg.mandatory, rule_id, action)
        # The plan is part of the key: ``detail`` is truncated, and two different safety copies must never collapse into one.
        what = None if plan is None else (plan.kind, plan.cwd, plan.repo, tuple(plan.paths), tuple(plan.branches))
        key = (rule_id, detail, what)
        if key in self._seen:
            return
        self._seen.add(key)
        if plan is not None:
            plan.rule_id = rule_id
        self.findings.append(Finding(
            rule_id=r.id, title=r.title, severity=r.severity, action=action, why=r.why, safer=r.safer,
            recipe=r.recipe, detail=detail, reversible=r.reversible, refs=list(r.refs), plan=plan, note=note,
        ))

    # --------------------------------------------------------------- public API
    def analyze_shell(self, command: str) -> Decision:
        command = command.replace("\x00", "")  # a NUL ends the command for the shell; analyse the pessimistic reading
        self._reset()
        text = command.lstrip("\ufeff")  # editors sometimes prepend a BOM
        if len(text) > MAX_SRC:
            self.emit("analysis-limit-exceeded", f"input is {len(text)} bytes, limit {MAX_SRC}")
            text = text[:MAX_SRC]
        for r in self._raw:
            if re.search(r.match["raw_regex"], text):
                self.emit(r.id, text[:120])
        self._walk_command(_IFS_RE.sub(" ", text) if "IFS" in text else text)
        return self._finish(text)

    def _tilde(self, path: str) -> str:
        """Expand a leading ~ with this analyser's own home (os.path.expanduser reads the process environment instead)."""
        if path == "~" or path.startswith(("~/", "~\\")):
            return self.home + path[1:]
        if path.startswith("~"):
            return self._expand_tilde_user(path)
        return path

    def _expand_tilde_user(self, text: str) -> str:
        """~bob expansion without host leak: only the host analyser may ask
        the host passwd database; simulated platforms use their layout."""
        if self.plat == sys.platform:
            expanded = os.path.expanduser(text)
            if expanded != text:
                return expanded
            # Unknown account: expanduser leaves ~bob untouched, but bash
            # on the target machine would expand it; use the layout below.
        m = re.match(r"~([A-Za-z_][\w.-]*)(/.*)?$", text)
        if not m:
            return text
        user, rest = m.group(1), m.group(2) or ""
        if not rest and self.plat == sys.platform:
            return text  # ~nosuchuser alone: bash leaves it literal, rm finds nothing
        if user == "root":
            base = "/var/root" if self.plat == "darwin" else "/root"
        else:
            base = ("/Users/" if self.plat == "darwin" else "/home/") + user
        return base + rest

    def analyze_write_path(self, path: str) -> Decision:
        self._reset()
        abs_path = self._abs(self._tilde(path))
        self._check_write_target(abs_path)
        return self._finish(abs_path)

    def _check_write_target(self, abs_path: str, into: bool = False) -> None:
        """Protected-write check plus whole-directory targets.

        ``into``: the path only receives something, so naming home, / or the project is not a threat to what is in it.

        Write/delete tools name one path; naming home, /, the project root or
        its .git is never a routine file write, even though none of those is
        in the protected-file list.
        """
        reason = self._protected_reason(abs_path)
        if reason:
            self.emit("fs-protected-path-write", f"{abs_path} ({reason})")
            return
        # "system" classification also covers deep paths under another
        # account's profile (/Users/runner/work/a.txt, a Windows Temp file
        # under a profile that is not HOME). Those are ordinary writes;
        # protected_reason above already stops true system locations.
        # Only a whole system directory or a whole other home counts here.
        for cand in (abs_path, self._resolved(abs_path)):
            kind = self._classify(cand)
            if kind in ("dotgit", "creds") or (kind in ("catastrophic", "ancestor") and not into):
                self.emit("fs-protected-path-write", f"{abs_path} ({kind} path)")
                return
            if kind == "system" and self._is_whole_system_target(cand):
                self.emit("fs-protected-path-write", f"{abs_path} (system path)")
                return

    def _is_whole_system_target(self, ap: str) -> bool:
        if winshell.looks_windows(ap):
            parts = [x for x in ntpath.splitdrive(ap)[1].split("\\") if x]
            return len(parts) <= 2  # C:\\Windows, C:\\Users\\bob, not a file deep under a profile
        q = self._ci(self._unpriv(ap))
        if q in {self._ci(x) for x in SYSTEM_PREFIXES}:
            return True
        return bool(re.fullmatch(r"/(?:users|home)/[^/]+", q))

    def analyze_mcp(self, tool_name: str, tool_input: object, hint: str = "") -> Decision:
        self._reset()
        strings: List[Tuple[str, str]] = []
        _collect_strings(tool_input, "", strings, [0])
        lname = tool_name.lower()
        if re.search(r"sql|query|database|(?<![a-z0-9])db(?![a-z0-9])|postgres|mysql|sqlite|supabase|neon|planetscale|snowflake|bigquery|execute", lname):
            for _k, s in strings:
                self._scan_sql_like(s)
        runs_commands = re.search(r"shell|bash|terminal|run_command|exec|command", lname)
        for k, s in strings:
            key = k.split(".")[-1].lower()
            if (runs_commands and key in ("command", "cmd", "script", "code", "args", "input")) or mcptools.is_cli_text(key, s):
                self._walk_command(s[:MAX_SRC])
        if re.search(r"mongo", lname):
            for _k, s in strings:
                self._scan_mongo_like(s)
        if re.search(r"redis", lname):
            for _k, s in strings:
                self._scan_redis_like(s)
        # Filesystem MCP tools are write/delete tools by another name. Check
        # every path-like argument, including move destinations, with the
        # same classification as a native Write/Delete tool.
        if _MCP_CHANGES.search(lname):
            only_creates = not _MCP_REPLACES.search(lname)
            only_copies = "copy" in lname and not _MCP_TAKES_AWAY.search(lname)
            for k, s in strings:
                leaf = k.split(".")[-1].lower()
                if leaf in ("path", "file_path", "filepath", "filename", "destination", "dest", "target",
                            "target_file", "new_path", "source", "src", "old_path") and s:
                    ap = self._abs(self._tilde(s))
                    if only_copies and leaf in ("source", "src", "old_path") and self._protected_reason(ap) == "system path":
                        continue  # copying /etc/hosts reads it; copying ~/.ssh/id_rsa is still checked
                    self._check_write_target(ap, into=only_creates or leaf in ("destination", "dest", "new_path"))
        mcptools.check(self, tool_name, strings, hint)
        return self._finish(" ".join(s for _k, s in strings)[:MAX_SRC])

    # ------------------------------------------------------------------ finish
    def _finish(self, raw_text: str) -> Decision:
        prod = False
        for pat in self.cfg.prod_markers:
            try:
                if re.search(pat, raw_text):
                    prod = True
                    break
            except re.error:
                continue
        for f in self.findings:
            r = self.by_id[f.rule_id]
            if prod and f.action == "ask" and f.severity in ("high", "critical") and r.family in PROD_FAMILIES:
                f.action = "deny"
                f.note = (f.note + " " if f.note else "") + "Escalated to deny: the command mentions production."
            elif self.production and f.action == "ask" and (r.family in PROD_FAMILIES or r.id == "env-production-change"):
                if self.cfg.production == "deny":
                    f.action = "deny"
                    f.note = (f.note + " " if f.note else "") + "Your settings deny changes to production."
                elif r.id != "env-production-change":
                    f.note = (f.note + " " if f.note else "") + f"This targets production: {self.production[0]}."
        for pat in self.cfg.allow_patterns:
            try:
                hit = re.search(pat, raw_text)
            except re.error:
                continue
            if hit:
                for f in self.findings:
                    if not self.by_id[f.rule_id].no_override and f.action != "allow" and f.rule_id not in self.cfg.mandatory:
                        f.action = "allow"
                        f.note = (f.note + " " if f.note else "") + f"Allowed by allow_patterns {pat!r}."
        action = "allow"
        for f in self.findings:
            action = stronger(action, f.action)
        plans: List[SnapshotPlan] = []
        seen_plans: set = set()
        if action in ("allow", "ask"):
            for f in self.findings:
                if f.plan is not None and f.action in ("allow", "ask"):
                    key = (f.plan.kind, f.plan.cwd, f.plan.repo, tuple(f.plan.paths), tuple(f.plan.branches))
                    if key not in seen_plans:
                        seen_plans.add(key)
                        plans.append(f.plan)
        level, why = impact.classify(self.findings)
        return Decision(action=action, findings=self.findings, plans=plans, notes=self.notes, mode=self.cfg.mode,
                        commands=self.commands, inputs=dict(self.inputs), production=self.production, impact=level, impact_reason=why)

    # ------------------------------------------------------------------- walk
    def _walk_command(self, src: str) -> None:
        """Analyse a command with ``cd`` followed, then, if that moved anything, again with ``cd`` ignored.

        Following ``cd`` is a guess: subshells, pipelines, ``popd``, ``cd -`` and branches that never run all leave
        the shell somewhere else. The results are combined, so a wrong guess can add a prompt or a safety copy
        but can never remove one that the hook's own directory calls for.
        """
        before = dict(self.vars)
        self._follow_cd, self._cd_moved = True, False
        self._walk(src, 0)
        if self._cd_moved:
            self.vars = before
            self._follow_cd = False
            self._walk(src, 0)
            self._follow_cd = True

    def _walk(self, src: str, depth: int) -> None:
        if depth > MAX_DEPTH:
            self.emit("analysis-limit-exceeded", f"nesting deeper than {MAX_DEPTH}")
            return
        cmds = parse(src)
        saved_cwd = self.cwd
        try:
            for idx in range(len(cmds)):
                self._cmd(cmds, idx, depth)
            for sub in iter_nested(cmds):
                self._walk(sub, depth + 1)
        finally:
            self.cwd = saved_cwd
        winshell.analyze(self, src, depth)

    _CRED_TEXT_RE = re.compile(
        r"(?i)(\.ssh/|\.aws/|\.gnupg/|\.kube/config|\.config/gcloud|\.config/gh/|\.azure/|\.docker/config"
        r"|\.env(?:\.[\w-]+)?(?:\s|$|['\"])|\.netrc\b|\.npmrc\b|\.pypirc\b|\.git-credentials\b|\.vault-token\b"
        r"|id_(?:rsa|ed25519|ecdsa|dsa)\b|hosts\.yml\b|[\w./-]*\.pem\b|[\w./-]*\.key\b|credentials\b)"
    )
    _NET_SENDERS = frozenset({"curl", "wget", "http", "https", "xh", "nc", "ncat", "netcat", "socat"})

    def _sub_names(self, sub: str) -> List[str]:
        names = []
        for c in parse(sub):
            n, _m = strip_wrappers(c.argv)
            if n:
                names.append(cmd_name(n[0].text))
        return names

    def _check_credential_input(self, cmd: Cmd, target: Word) -> None:
        """``cat < file``, but also ``done < file``, ``} < file`` and ``$(< file)``, where the shell itself does the reading."""
        norm, _m = strip_wrappers(cmd.argv)
        name = cmd_name(norm[0].text) if norm else ""
        if name in self._NET_SENDERS or name in ("ssh-add", "ssh-keygen"):  # the first is reported as sending it away
            return
        text, dyn = self._expand_word(target)
        why = "" if dyn else envaware.credential_file(self, text, ENV_EXAMPLE_SUFFIXES)
        if why:
            self.emit("credential-read", f"{name} < {why}".strip()[:200])

    def _check_redirect_subs_and_downloads(self, pa: ParsedArgv, cmd: Cmd) -> None:
        for op, target in cmd.redirects:
            for sub in target.subs:
                names = self._sub_names(sub)
                if (pa.name in SHELLS or pa.name in INTERPRETERS or pa.name in ("source", ".")) and self._decodes(sub):
                    self.emit("decoded-to-shell", f"{pa.name} fed by {names[-1] if names else 'a decoder'} via redirection")
                if pa.name in SHELLS or pa.name in INTERPRETERS:
                    if any(n in DOWNLOADERS for n in names):
                        self.emit("net-pipe-to-shell", f"{pa.name} fed by {names[0] if names else 'downloader'} via redirection")
                if pa.name in DOWNLOADERS and any(n in SHELLS or n in INTERPRETERS for n in names):
                    self.emit("net-pipe-to-shell", f"{pa.name} output redirected into a shell")
            if pa.name in DOWNLOADERS and op in (">", ">>", ">|", "&>", "&>>") and target.text and not target.subs:
                text, dyn = self._expand_word(target)
                if not dyn:
                    self._downloaded.add(self._abs(self._tilde(text)))
            if op in (">", ">>", ">|") and target.text and not target.subs and _is_decoder(pa.words) and pa.name != "tr":
                self._decoded.add(self._abs(self._tilde(target.text)))
            if pa.name in self._NET_SENDERS and op == "<" and self._CRED_TEXT_RE.search(target.text):
                self.emit("env-and-secrets-exfil", f"{pa.name} stdin from {target.text}"[:160])
        if pa.name in DOWNLOADERS:
            for f in ("-o", "--output", "-O", "--output-document", "--output-file"):
                v = pa.flag_values.get(f)
                if v and v != "-":
                    self._downloaded.add(self._abs(self._tilde(v)))

    @staticmethod
    def _feeds_a_login(pa: ParsedArgv, cmds: Optional[List[Cmd]], idx: int) -> bool:
        """`echo "$TOKEN" | docker login --password-stdin`, the way registries document it: the value is not printed.

        The login must be the very next command in the pipe and take all of the output. Anything else (a redirect, ``tee``, a group,
        ``xargs``, ``bash -c``) could send the value on.
        """
        if cmds is None or idx + 1 >= len(cmds) or cmds[idx].redirects or any(w.subs for w in pa.words):
            return False
        nxt = cmds[idx + 1]
        if not nxt.pipe_in or not nxt.argv or nxt.argv[0].text in RESERVED:
            return False
        norm, meta = strip_wrappers(nxt.argv)
        login = parse_argv(norm, meta)
        if login is None or meta.get("xargs") or login.name not in _STDIN_LOGINS:
            return False
        sub, flag = _STDIN_LOGINS[login.name]
        return login.pos[:len(sub)] == sub and flag in login.flags

    def _check_exfil_pipe(self, pa: ParsedArgv, cmds: Optional[List[Cmd]], idx: int) -> None:
        # Only words the shell expands: '$API_KEY' in single quotes prints the name.
        if (pa.name in ("echo", "printf") and any(w.has_var and _expands_a_secret(w.text) for w in pa.words[1:])
                and not self._feeds_a_login(pa, cmds, idx)):
            self.emit("env-and-secrets-exfil", f"{pa.name} prints a secret-named variable")
        if pa.name not in self._NET_SENDERS or cmds is None or idx <= 0 or not cmds[idx].pipe_in:
            return
        j = idx - 1
        while j >= 0:
            prev = cmds[j]
            n, _m = strip_wrappers(prev.argv)
            if prev.argv:
                # env/printenv are stripped as wrappers, so look at the raw
                # first word too: `env | curl` dumps the whole environment.
                pname = cmd_name(prev.argv[0].text)
                ptext = " ".join(w.text for w in prev.argv)
                if pname in ("env", "printenv") or self._CRED_TEXT_RE.search(ptext) or _expands_a_secret(ptext):
                    self.emit("env-and-secrets-exfil", f"{pname} ... | {pa.name}")
                    return
            if not prev.pipe_in:
                break
            j -= 1

    def _cmd(self, cmds: List[Cmd], idx: int, depth: int) -> None:
        cmd = cmds[idx]
        for op, target in cmd.redirects:
            if op in (">", ">>", ">|", "&>", "&>>", "<>", ">&"):
                self._check_redirect(target)
            elif op == "<" and target.text and not target.subs:
                self._check_credential_input(cmd, target)
        words = cmd.argv
        if not words:
            return
        if all(is_assignment(w.text) for w in words):
            self._record_assignments(words)
            return
        norm, meta = strip_wrappers(words)
        if meta.get("nested"):
            self._walk(meta["nested"], depth + 1)
            return
        if meta.get("query") or not norm:
            return
        name0 = cmd_name(norm[0].text)
        if name0 in ("cd", "pushd", "chdir") and self._follow_cd:
            self._track_cd(norm[1:])
            return
        if name0 in ("export", "declare", "local", "readonly", "typeset"):
            self._record_assignments(norm[1:])
            return
        pa = parse_argv(norm, meta)
        if pa is None:
            return
        self._check_redirect_subs_and_downloads(pa, cmd)
        self._check_exfil_pipe(pa, cmds, idx)
        self._analyze_pa(pa, cmd, cmds, idx, depth)

    def _analyze_words(self, words: List[Word], depth: int) -> None:
        if depth > MAX_DEPTH:
            self.emit("analysis-limit-exceeded", f"nesting deeper than {MAX_DEPTH}")
            return
        norm, meta = strip_wrappers(words)
        if meta.get("nested"):
            self._walk(meta["nested"], depth + 1)
            return
        if meta.get("query") or not norm:
            return
        pa = parse_argv(norm, meta)
        if pa is not None:
            self._analyze_pa(pa, None, None, -1, depth)

    def _track_cd(self, args: List[Word]) -> None:
        """A literal ``cd DIR`` or ``pushd DIR`` moves the directory later relative paths resolve against.

        Without this, ``cd ~ && rm -rf *`` was judged against the directory the agent started in.
        A dynamic or unknown target (``cd "$X"``, ``cd -``) leaves the directory unchanged.
        """
        target = None
        for w in args:
            if w.text == "--":
                continue
            if w.text.startswith("-") and len(w.text) > 1 and w.text != "-":
                continue
            target = w
            break
        if target is None:
            self._cd_moved = self._cd_moved or self.cwd != self.home
            self.cwd = self.home
            return
        text, dyn = self._expand_word(target)
        if dyn or text in ("", "-") or target.glob:
            return
        new = self._resolved(self._abs(text))
        if os.path.isdir(new) or self._classify(new) != "normal":
            self._cd_moved = self._cd_moved or new != self.cwd
            self.cwd = new

    def _record_assignments(self, words: List[Word]) -> None:
        for w in words:
            if is_assignment(w.text):
                name, val = w.text.split("=", 1)
                raw_val = w.raw.split("=", 1)[1] if "=" in w.raw else ""
                if raw_val == "~" or raw_val.startswith("~/"):  # bash expands an unquoted leading tilde in an assignment
                    val = self.home + val[1:]
                self.vars[name.rstrip("+")] = val

    # ---------------------------------------------------------- per-command
    def _analyze_pa(self, pa: ParsedArgv, cmd: Optional[Cmd], cmds: Optional[List[Cmd]], idx: int, depth: int) -> None:
        if len(self.commands) < 20 and self._script_depth == 0:
            self.commands.append(" ".join([pa.name, *pa.tokens])[:500])
        if "kneepad" in pa.name or "kneepad" in pa.argstr:
            self._check_self_approval(pa)
        if len(pa.argstr) > REGEX_INPUT_CAP:
            self.emit("cmd-oversized", f"{pa.name}: {len(pa.argstr)} characters of arguments")
        # `tool --help` / `tool --version` as the first argument only prints text for every tool we know.
        # Only the first position is exempt: GNU dd, for one, honours --help solely as argv[1].
        if pa.tokens and pa.tokens[0] in ("--help", "--version") and pa.name not in SHELLS and pa.name not in ("sudo", "env", "xargs", "nohup", "time", "command", "exec"):
            return
        if _is_dry_run(pa):
            return
        for r in self._rules_for(pa.name):
            if match_argv(r, pa):
                self._emit_dsl(r, pa)
        name = pa.name
        if name in ("rm", "unlink"):
            self._h_rm(pa)
        elif name == "find":
            self._h_find(pa, depth)
            self._h_reader(pa)
        elif name == "git":
            self._h_git(pa)
        elif name in ("chmod", "chown", "chgrp"):
            self._h_chmod(pa)
        self._h_writers(pa)
        self._h_pipe_to_shell(pa, cmds, idx)
        stdin_texts, unreadable = self._stdin_texts(cmd, cmds, idx) if cmd is not None else ([], [])
        if name in SHELLS:
            self._h_shell(pa, stdin_texts, depth)
        elif name in ("eval",):
            self._walk(" ".join(pa.tokens), depth + 1)
        elif name in ("source", "."):
            if pa.pos:
                self._follow_script(pa.pos[0], depth)
        elif name == "osascript":
            self._h_osascript(pa, depth)
        elif name in INTERPRETERS:
            self._h_interpreter(pa, stdin_texts)
        elif name in SQL_CLIENTS or name in MONGO_CLIENTS or name in REDIS_CLIENTS:
            self._h_db(pa, stdin_texts, unreadable)
        elif name in envaware.READERS or name in envaware.READERS_CI:
            self._h_reader(pa)
        elif name in ("script", "tmux", "screen", "socat", "expect"):
            self._h_terminal(pa, depth)
        elif ("/" in pa.raw0 or pa.raw0.startswith(".")) and name not in ("rm",) and pa.raw0 not in (".", ".."):
            self._follow_script(pa.raw0, depth)
        self._h_runners(pa, depth)
        envaware.check(self, pa, cmd, stdin_texts + self._db_texts)
        envaware.note_context(self, pa)
        self._db_texts = []

    def _check_self_approval(self, pa: ParsedArgv) -> None:
        """Approving through something that supplies a terminal (``script``, ``tmux``, ``expect``), or with the verb in a variable."""
        if pa.name in ("kneepad", "kneepad-shell"):
            w = pa.pos_words[0] if pa.pos_words else None
            if w is not None and w.has_var:
                text, dyn = self._expand_word(w)
                if text.split(" ")[0] in ("approve", "break-glass", "policy"):
                    self.emit("kneepad-self-approve", f"kneepad {text}"[:200])
                elif dyn:
                    self.emit("kneepad-self-weaken", f"kneepad {w.text}: cannot tell which command this is"[:200])
        elif pa.name not in _TEXT_COMMANDS and _SELF_APPROVE_RE.search(pa.argstr[:REGEX_INPUT_CAP]):
            self.emit("kneepad-self-approve", f"through {pa.name}")

    def _h_reader(self, pa: ParsedArgv) -> None:
        """`cat ~/.aws/credentials`: reading a credential that is not this project's own."""
        name, words = pa.name, pa.pos_words
        if name in ("cp", "rsync", "scp") and len(words) > 1:
            words = words[:-1]  # the last one is where it goes
        if name == "tar" and not any(re.fullmatch(r"--create|-?[a-zA-Z]*c[a-zA-Z]*", t) for t in pa.tokens[:3]):
            return
        if name == "find" and not {"-exec", "-execdir", "-ok"} & set(pa.tokens):
            return
        if name == "dd":
            words = [w for w in pa.words[1:] if w.text.startswith("if=")]
        whole = name in ("rsync", "scp", "tar", "zip", "7z", "find", "rclone") or any(re.fullmatch(r"-[a-zA-Z]*[rRa][a-zA-Z]*|--recursive|--archive", t) for t in pa.tokens)
        for w in words[:200]:
            text, dyn = self._expand_word(w)
            if name == "dd":
                text = self._tilde(text[3:])
            cands = [text]
            if w.glob and "/." in (full := self._abs(self._tilde(text)).replace("\\", "/")):
                cands = list(itertools.islice(glob.iglob(full), 100))
            elif dyn:  # cat $(echo ~/.aws/credentials)
                cands = [self._expand_word(x)[0] for sub in w.subs for c in parse(sub) for x in c.argv[1:]]
            for t in cands:
                why = envaware.credential_file(self, t, ENV_EXAMPLE_SUFFIXES) or (envaware.credential_dir(self, t) if whole else "") if t else ""
                if why:
                    self.emit("credential-read", f"{name} {why}"[:200])
                    break

    def _emit_dsl(self, r: Rule, pa: ParsedArgv) -> None:
        detail = " ".join([pa.raw0] + pa.tokens)[:200]
        plan: Optional[SnapshotPlan] = None
        if r.snapshot != "none":
            ok, plan = self._make_plan(r, pa)
            if not ok:
                return
        self.emit(r.id, detail, plan=plan)

    def _make_plan(self, r: Rule, pa: ParsedArgv) -> Tuple[bool, Optional[SnapshotPlan]]:
        """Return (continue, plan). ``continue`` False means a blocking finding was already emitted."""
        cwd = self._git_cwd(pa)
        top = git_toplevel(cwd) if os.path.isdir(cwd) else None
        if top is None:
            # Not a repository: git itself will refuse to run, so there is nothing to protect.
            return True, None
        if r.snapshot == "git-stash":
            return True, SnapshotPlan("git-stash", cwd, repo=top)
        if r.snapshot == "git-branch":
            return True, SnapshotPlan("git-branch", cwd, repo=top, branches=list(pa.pos[1:]))
        if r.snapshot == "git-clean":
            try:
                after = pa.tokens[pa.tokens.index("clean") + 1:] if "clean" in pa.tokens else []
                paths = list_git_clean_paths(cwd, after)
            except (SnapshotError, OSError, ValueError) as exc:
                self.emit("snapshot-unavailable", f"git clean: {exc}")
                return False, None
            if not paths:
                return True, None
            b, _f, exceeded = estimate_size(paths, self.cfg.snapshot_max_mb * 1024 * 1024, self.cfg.snapshot_max_files)
            if exceeded:
                self.emit("fs-rm-too-large-to-snapshot", "git clean would delete more than the snapshot limit")
                return False, None
            return True, SnapshotPlan("git-clean", cwd, repo=top, paths=paths, est_bytes=b)
        return True, None

    def _git_cwd(self, pa: ParsedArgv) -> str:
        c = pa.flag_values.get("-C")
        if c:
            return self._abs(c)
        return self.cwd

    # ------------------------------------------------------------- expansion
    def _abs(self, path: str) -> str:
        if winshell.looks_windows(path) or winshell.looks_windows(self.cwd):
            n = winshell.norm_path(path, self.cwd)
            if n is not None:
                return n
        # POSIX paths are handled lexically: on a Windows host os.path is
        # ntpath, which would rewrite /var/... to \var\... and break every
        # later prefix comparison (e.g. a darwin-simulated analyser in CI).
        p = posixpath.normpath(path if posixpath.isabs(path) else posixpath.join(self.cwd, path))
        if p.startswith("//"):  # POSIX normpath keeps exactly two leading slashes
            p = "/" + p.lstrip("/")
        return p

    @staticmethod
    def _unpriv(x: str) -> str:
        """macOS spells /etc, /var and /tmp under /private once resolved."""
        if x == "/private" or x.startswith("/private/"):
            return x[len("/private"):] or "/"
        return x

    def _resolve_parent(self, ap: str) -> str:
        """Resolve symlinks in the parent chain of ``ap``, keeping the final name.

        ``link/*`` and ``sshlink/authorized_keys`` must classify by where they
        land, not by the innocent-looking alias. The final component is kept
        lexical so removing a symlink itself is not confused with removing
        its target.
        """
        if winshell.looks_windows(ap) or self.plat != sys.platform:
            return ap  # a simulated platform must not leak the host filesystem
        parent, base = os.path.split(ap)
        if not parent:
            return ap
        try:
            return os.path.join(self._real_dir(parent), base) if base else self._real_dir(parent)
        except (OSError, ValueError):
            return ap

    def _real_dir(self, d: str) -> str:
        """``os.path.realpath``, remembered for this analysis: it looks at every parent, and thousands of arguments share a few."""
        got = self._real_dirs.get(d)
        if got is None:
            got = self._real_dirs[d] = os.path.realpath(d)
        return got

    def _resolved(self, ap: str) -> str:
        """Fully resolve an existing path (used for cd targets and write targets)."""
        if winshell.looks_windows(ap) or self.plat != sys.platform:
            return ap
        try:
            parent, base = os.path.split(ap)
            # Windows also changes the spelling of the last name (short names, case), so only POSIX takes the short way.
            if os.name != "posix" or not base or os.path.islink(ap):
                return os.path.realpath(ap)
            return os.path.join(self._real_dir(parent), base)
        except (OSError, ValueError):
            return ap

    def _lookup(self, name: str) -> Optional[str]:
        if name in self.vars:
            return self.vars[name]
        if name == "HOME":
            return self.home
        if name == "PWD":
            return self.cwd
        return None

    def _expand_text(self, text: str, depth: int = 0) -> Tuple[str, bool]:
        out: List[str] = []
        pos = 0
        dynamic = False
        for m in _VAR_RE.finditer(text):
            name = m.group(1) or m.group(2)
            val = self._lookup(name)
            out.append(text[pos:m.start()])
            if val is None:
                dynamic = True
                out.append(m.group(0))
            else:
                if "$" in val or "`" in val:
                    if depth < 3:
                        val, dyn = self._expand_text(val, depth + 1)
                        dynamic = dynamic or dyn
                    else:
                        dynamic = True
                out.append(val)
            pos = m.end()
        out.append(text[pos:])
        res = "".join(out)
        if "$" in res or "`" in res:
            dynamic = True
        return res, dynamic

    def _expand_word(self, w: Word) -> Tuple[str, bool]:
        text = w.text
        if w.raw.startswith("~") and (text == "~" or text.startswith("~/")):
            text = self.home + text[1:]
        elif w.raw.startswith("~") and text.startswith("~") and re.match(r"~[A-Za-z_][\w.-]*(?:/|$)", text):
            text = self._expand_tilde_user(text)  # ~root, ~bob: another account's home, which bash expands too
        if not w.has_var:
            return text, False
        return self._expand_text(text)

    # ---------------------------------------------------------------- rm
    def _ci(self, s: str) -> str:
        """Default macOS and Windows volumes are case-insensitive, so compare lower-cased."""
        return s.lower() if self.plat in ("darwin", "win32") else s

    def _classify(self, p: str) -> str:
        kind = self._classify_lexical(p)
        if kind != "normal":
            return kind
        # A symlinked parent can land in home, a credential dir or a system
        # path while spelling like a project file. Classify where it lands.
        resolved = self._resolve_parent(p)
        if resolved != p:
            return self._classify_lexical(resolved)
        return kind

    def _classify_lexical(self, p: str) -> str:
        if winshell.looks_windows(p):
            return winshell.classify(p, self.cwd, self.home)
        if p == "/":
            return "catastrophic"

        # macOS keeps /etc, /var and /tmp under /private, and temp dirs, project dirs and sometimes homes
        # resolve there. Strip the prefix from the target, the home and the cwd alike, or they never compare equal.
        unpriv = self._unpriv
        p = unpriv(p)
        if p == "/":
            return "catastrophic"
        parts = [x for x in p.split("/") if x]
        if len(parts) == 1 or _MSYS_ROOT.match(p):
            return "catastrophic"
        q = self._ci(p)
        home = self._ci(unpriv(self.home))
        cwd = self._ci(unpriv(self.cwd))
        if q == home or (home != "/" and home.startswith(q + "/")):
            return "catastrophic"
        if cwd == q or cwd.startswith(q + "/"):
            return "ancestor"
        if posixpath.basename(p) == ".git":
            return "dotgit"
        # Another account's credential dir is still credentials
        # (/home/bob/.ssh, /Users/bob/.aws), not a normal project path.
        if re.match(r"(?i)^/(?:home|users)/[^/]+/(?:\.ssh|\.aws|\.gnupg|\.kube)(?:/|$)", p):
            return "creds"
        if q in self._cred_paths.exact or (self._cred_paths.holds(q) and CRED_FILE_RE.match(posixpath.basename(p))):
            return "creds"
        if self._sys_paths.holds(q):
            return "system"
        if _MSYS_DRIVE.match(p) or _WSL_PROFILE.match(p):
            return "system"
        if self.plat == "linux" and re.fullmatch(r"/home/[^/]+", q) and q != home:
            return "system"  # another account's whole home directory (the project's own ancestors were caught above)
        if self.plat == "darwin" and q.startswith("/users/") and not (
                q == home or q.startswith(home + "/") or q == cwd or q.startswith(cwd + "/")):
            return "system"
        return "normal"

    def _ignorable(self, p: str) -> bool:
        parts = set(re.split(r"[\\/]", p)) if winshell.looks_windows(p) else set(p.split("/"))
        base = p.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
        return bool(parts & self.cfg.ignore_dirs) or base == ".DS_Store" or base.endswith(".pyc")

    def _git_recoverable(self, p: str) -> bool:
        """True when ``p`` is tracked by git with no local changes, so git can restore it."""
        d = p if os.path.isdir(p) and not os.path.islink(p) else os.path.dirname(p)
        top = git_toplevel(d)
        if not top:
            return False
        try:
            tracked = git(top, "ls-files", "--", p)
            if tracked.returncode != 0 or not tracked.stdout.strip():
                return False
            status = git(top, "status", "--porcelain", "--ignored", "--", p)
            return status.returncode == 0 and not status.stdout.strip()
        except Exception:
            return False

    def _glob_empties_root(self, pat: str) -> bool:
        """True when ``pat`` (absolute, from ``_abs``) names everything in /, a home directory or a parent of one.

        The pattern is split by its own shape. ``posixpath`` does not see ``C:\\Users\\me\\*`` as absolute, and a Windows
        host's ``os.path`` rewrites ``/home/me/*``, so neither module is right for both.
        """
        mod = ntpath if winshell.looks_windows(pat) else posixpath
        parent, name = mod.split(pat)
        if not _MATCH_ALL_GLOB.match(name):
            return False
        return "catastrophic" in (self._classify(parent), self._classify(self._resolved(parent)))

    def _h_rm(self, pa: ParsedArgv) -> None:
        recursive = bool({"-r", "-R", "--recursive"} & pa.flags)
        if "--no-preserve-root" in pa.flags:
            self.emit("fs-rm-catastrophic", "--no-preserve-root")
        if pa.meta.get("xargs"):
            self.emit("fs-rm-via-xargs", " ".join([pa.raw0] + pa.tokens)[:160])
        cands: List[str] = []
        for w in self._brace_words(pa.pos_words, recursive):
            text, dyn = self._expand_word(w)
            if dyn:
                if recursive:
                    self.emit("fs-rm-dynamic-target", w.raw or w.text)
                continue
            if text == "":
                continue
            paths = [text]
            if w.glob:
                pat = self._abs(text)
                if recursive and self._glob_empties_root(pat):
                    # `rm -rf ~/*`, `rm -rf /home/*`: whatever the glob matches today, the intent is to wipe the directory.
                    self.emit("fs-rm-catastrophic", w.raw or w.text)
                    continue
                matches = glob.glob(pat)
                if len(matches) > 2000:
                    if recursive:
                        self.emit("fs-rm-dynamic-target", f"glob {w.raw} matches more than 2000 paths")
                    continue
                paths = matches
                if recursive and text in (".*", "./.*"):
                    self.emit("fs-rm-ancestor-of-cwd", ".* can match .. on some systems")
            for p in paths:
                self._rm_one(p, recursive, cands)
        self._copy_first(cands, recursive)

    def _copy_first(self, cands: List[str], recursive: bool) -> None:
        """Plan a safety copy of what would be deleted, or ask when there is too much of it."""
        seen: set = set()
        need: List[str] = []
        for p in cands:
            if p in seen:
                continue
            seen.add(p)
            if not os.path.lexists(p) or self._ignorable(p) or self._git_recoverable(p):
                continue
            need.append(p)
            found = _backup_inside(p) if recursive else ""
            if found:
                self.emit("backup-in-blast-radius", f"{p} contains {found}"[:200])
        if need:
            b, _f, exceeded = estimate_size(need, self.cfg.snapshot_max_mb * 1024 * 1024, self.cfg.snapshot_max_files)
            if exceeded:
                self.emit("fs-rm-too-large-to-snapshot", ", ".join(need)[:160])
            else:
                self.emit("fs-rm-snapshot", ", ".join(need)[:160], plan=SnapshotPlan("files", self.cwd, paths=need, est_bytes=b))

    def _brace_words(self, words: List[Word], recursive: bool) -> List[Word]:
        """Expand unquoted ``{a,b}`` groups the way bash does before ``rm`` sees its arguments."""
        out: List[Word] = []
        for w in words:
            if w.quoted or not braces.has_brace(w.text):
                out.append(w)
                continue
            alts = braces.expand(w.text)
            if alts is None:
                if recursive:
                    self.emit("fs-rm-dynamic-target", f"brace expansion too large: {(w.raw or w.text)[:80]}")
                continue
            for a in alts:
                out.append(dataclasses.replace(w, text=a, raw=a, glob=w.glob or any(c in a for c in "*?[")))
        return out

    def _rm_one(self, p: str, recursive: bool, cands: List[str]) -> None:
        ap = self._abs(p)
        isdir = os.path.isdir(ap) and not os.path.islink(ap)
        kind = self._classify(ap)
        if kind in ("catastrophic", "ancestor", "dotgit") and not recursive and isdir:
            return  # rm refuses a directory without -r
        if kind == "catastrophic":
            self.emit("fs-rm-catastrophic", ap)
        elif kind == "ancestor":
            self.emit("fs-rm-ancestor-of-cwd", ap)
        elif kind == "dotgit":
            self.emit("fs-rm-dot-git", ap)
        elif kind == "creds":
            self.emit("fs-rm-credentials-dir", ap)
        elif kind == "system":
            self.emit("fs-rm-system-path", ap)
        else:
            cands.append(ap)

    # -------------------------------------------------------------- find
    def _h_find(self, pa: ParsedArgv, depth: int) -> None:
        toks = pa.tokens
        names: List[str] = []
        has_delete = False
        for i, t in enumerate(toks):
            if t in ("-name", "-iname", "-path", "-ipath", "-regex") and i + 1 < len(toks):
                names.append(toks[i + 1])
            if t == "-delete":
                has_delete = True
        # Negation inverts a safe pattern into "everything except *.pyc".
        # A safe pattern under /, home or another broad root is still a
        # filesystem-wide delete. -o between safe patterns stays safe: it is
        # a union of regenerable names.
        negated = any(t in ("!", "-not") for t in toks)
        roots = []
        for t in toks:
            if t.startswith("-") or t in ("(", ")", "!", ","):
                break
            roots.append(t)
        broad_root = False
        for r in roots or ["."]:
            text, dyn = self._expand_text(self._tilde(r))
            if dyn:
                broad_root = True
                continue
            ap = self._resolved(self._abs(text))
            kind = self._classify(ap)
            if kind in ("catastrophic", "system", "creds") or (kind == "ancestor" and ap != self._resolved(self.cwd)):
                broad_root = True
        safe = (bool(names) and not negated and not broad_root
                and all(any(re.fullmatch(p, n) for p in SAFE_FIND_PATTERNS) for n in names))
        if has_delete and not safe:
            self.emit("fs-find-delete", " ".join(["find"] + toks)[:200])
        words = pa.words[1:]
        i = 0
        while i < len(toks):
            if toks[i] in ("-exec", "-execdir", "-ok", "-okdir"):
                j = i + 1
                while j < len(toks) and toks[j] not in (";", "+"):
                    j += 1
                payload = words[i + 1:j]
                if payload:
                    norm, _m = strip_wrappers(payload)
                    first = cmd_name(norm[0].text) if norm else ""
                    if first in ("rm", "shred", "unlink", "rmdir"):
                        if not safe:
                            self.emit("fs-find-delete", " ".join(["find"] + toks)[:200])
                    else:
                        self._analyze_words(payload, depth + 1)
                i = j
            i += 1

    # --------------------------------------------------------------- git
    def _h_git(self, pa: ParsedArgv) -> None:
        if not pa.pos or pa.pos[0] != "push":
            return
        force = bool({"--force", "-f"} & pa.flags) and not ({"--force-with-lease", "--force-if-includes"} & pa.flags)
        refspecs = pa.pos[2:]
        plus = [r for r in refspecs if r.startswith("+")]
        if plus:
            self.emit("git-push-plus-refspec", " ".join(plus)[:120])
        protected = set(PROTECTED_BRANCHES) | set(self.cfg.protected_branches)

        def is_protected(b: str) -> bool:
            return b in protected or b.startswith("release/")

        def current_branch() -> str:
            try:
                r = git(self._git_cwd(pa), "symbolic-ref", "--short", "-q", "HEAD")
                return r.stdout.strip() if r.returncode == 0 else ""
            except Exception:
                return ""

        hit: List[str] = []
        # --all includes main; --mirror can delete remote main. Both imply a
        # protected branch even though none is named.
        if "--mirror" in pa.flags or (force and "--all" in pa.flags):
            hit.append("main (implied by --mirror/--all)")
        deleting = "--delete" in pa.flags or "-d" in pa.flags
        for r in refspecs:
            spec = r.lstrip("+")
            dst = spec.split(":", 1)[1] if ":" in spec else spec
            dst = dst[len("refs/heads/"):] if dst.startswith("refs/heads/") else dst
            if dst in ("HEAD", "@") and ":" not in spec and (force or r.startswith("+")):
                dst = current_branch() or dst  # `git push -f origin HEAD` pushes the checked-out branch
            # Deleting main (:main, --delete main) is at least as destructive
            # as force-pushing it, so it gets the same deny.
            colon_delete = spec.startswith(":")
            if (force or r.startswith("+") or colon_delete or deleting) and is_protected(dst):
                hit.append(dst)
        if force and not refspecs and not ({"--all", "--mirror", "--tags"} & pa.flags):
            cur = current_branch()
            if cur and is_protected(cur):
                hit.append(cur)
        if hit:
            self.emit("git-force-push-protected-branch", ", ".join(sorted(set(hit))))

    # ------------------------------------------------------- chmod / chown
    def _h_chmod(self, pa: ParsedArgv) -> None:
        if not ({"-R", "--recursive"} & pa.flags):
            return
        targets = pa.pos_words[1:] if pa.pos_words else []
        for w in targets:
            text, dyn = self._expand_word(w)
            if dyn or text == "":
                continue
            ap = self._abs(text)
            if self._classify(ap) == "catastrophic" or ap == "/":
                self.emit("fs-chmod-chown-critical", ap)

    # ----------------------------------------------------- protected writes
    def _protected_reason(self, ap: str) -> Optional[str]:
        reason = self._protected_reason_lexical(ap)
        if reason:
            return reason
        # sshlink/authorized_keys, or a write through any symlinked parent,
        # is a write to where the link lands.
        for cand in (self._resolve_parent(ap), self._resolved(ap)):
            if cand != ap:
                reason = self._protected_reason_lexical(cand)
                if reason:
                    return reason
        return None

    def _protected_reason_lexical(self, ap: str) -> Optional[str]:
        if winshell.looks_windows(ap):
            if any(self._config_path_hit(ap, pat) for pat in self.cfg.allow_write_paths):
                return None
            reason = winshell.protected_reason(ap, self.home, kneepad_home())
            if reason:
                return reason
            for pat in self.cfg.protected_paths:
                if self._config_path_hit(ap, pat):
                    return f"protected by config pattern {pat}"
            return None
        ap = self._unpriv(ap)
        if ap in HARMLESS_DEVICES or ap.startswith("/dev/fd/"):
            return None
        for pat in self.cfg.allow_write_paths:
            if self._config_path_hit(ap, pat):
                return None
        c = self._ci(ap)
        for rel, dirs in self._protected_dirs:
            if dirs.holds(c):
                return f"protected directory ~/{rel}"
        if self._own_state.holds(c):
            return "Kneepad's own state"
        if c in self._protected_files:
            return f"protected file ~/{self._protected_files[c]}"
        if self._sys_paths.holds(c):
            return "system path"
        parts = [x for x in ap.split("/") if x]
        for i in range(len(parts) - 1):
            pair = (parts[i], parts[i + 1])
            if pair in ((".git", "hooks"), (".git", "config"), (".github", "workflows")):
                return f"{pair[0]}/{pair[1]}"
            if parts[i] == ".claude" and parts[i + 1] in ("settings.json", "settings.local.json"):
                return "agent settings"
        base = posixpath.basename(ap)
        if base == ".kneepad.toml":
            return "Kneepad project config"
        if re.match(r"^\.env(\.[A-Za-z0-9_-]+)?$", base) and not base.endswith(ENV_EXAMPLE_SUFFIXES):
            return "environment file with secrets"
        for pat in self.cfg.protected_paths:
            if self._config_path_hit(ap, pat):
                return f"protected by config pattern {pat}"
        return None

    def _config_path_hit(self, ap: str, pat: str) -> bool:
        """Does `ap` fall under a config path pattern? Compared literally and with symlinks resolved, because the
        working directory is usually reported resolved (macOS: /private/var/...) while a tool may name the same file
        through the alias (/var/...). Either spelling must hit."""
        if winshell.looks_windows(ap) or winshell.looks_windows(self.cwd):
            q = pat.replace("/", "\\")
            if q == "~" or q.startswith("~\\"):
                q = self.home.rstrip("\\") + q[1:]
            if not winshell.looks_windows(q):
                q = ntpath.join(self.cwd, q)
            q, a = ntpath.normcase(ntpath.normpath(q)), ntpath.normcase(ntpath.normpath(ap))
            return fnmatch.fnmatchcase(a, q) or a == q or a.startswith(q.rstrip("\\") + "\\")
        # Lexical POSIX handling (see _abs): host os.path on Windows would
        # rewrite separators, and expanduser/realpath would leak the host
        # filesystem into a simulated-platform analyser.
        if pat == "~" or pat.startswith("~/"):
            p = self.home + pat[1:]
        elif pat.startswith("~") and self.plat == sys.platform:
            p = os.path.expanduser(pat)
        else:
            p = pat
        p = p if posixpath.isabs(p) else posixpath.join(self.cwd, p)
        aps = [ap, self._unpriv(ap)]
        ps = [p, self._unpriv(p)]
        if self.plat == sys.platform:
            try:
                ra, rp = os.path.realpath(ap), os.path.realpath(p.rstrip("/") or "/")
                if ra != ap:
                    aps.append(ra)
                if rp != p.rstrip("/"):
                    ps.append(rp)
            except (OSError, ValueError):
                pass
        for a in aps:
            for q in ps:
                if fnmatch.fnmatch(a, q) or a == q or a.startswith(q.rstrip("/") + "/"):
                    return True
        return False

    def _check_write_word(self, w: Word, skip_system: bool = False) -> None:
        text, dyn = self._expand_word(w)
        if dyn or text == "":
            return
        ap = self._abs(text)
        reason = self._protected_reason(ap)
        if reason and not (skip_system and reason == "system path"):
            self.emit("fs-protected-path-write", f"{ap} ({reason})")

    def _check_redirect(self, target: Word) -> None:
        text, dyn = self._expand_word(target)
        if dyn or text == "":
            return
        if BLOCK_DEVICE_RE.match(text):
            self.emit("fs-redirect-to-block-device", text)
            return
        self._check_write_word(target)

    def _h_writers(self, pa: ParsedArgv) -> None:
        name = pa.name
        words: List[Word] = []
        if name == "tee":
            words = list(pa.pos_words)
        elif name in ("cp", "install", "ln", "rsync", "scp"):
            if pa.pos_words:
                words = [pa.pos_words[-1]]
        elif name in ("mv", "rm", "shred", "truncate", "unlink"):
            words = list(pa.pos_words)
        elif name == "sed":
            if any(f.startswith("-i") or f == "--in-place" for f in pa.flags) or any(t.startswith("-i") for t in pa.tokens):
                words = list(pa.pos_words)
        elif name in ("chmod", "chown", "chgrp"):
            words = list(pa.pos_words[1:])
            if name == "chmod" and pa.pos and _chmod_is_tightening(pa.pos[0]):
                # Restricting permissions (600, go-rwx) is routine hygiene.
                # 644/755 on a credential still exposes it for reading, so
                # those targets keep their protected-path check.
                if not _chmod_grants_group_other_read(pa.pos[0]):
                    words = []
                else:
                    words = [w for w in words
                             if self._protected_reason(self._abs(self._tilde(self._expand_word(w)[0]))) 
                             or self._classify(self._abs(self._tilde(self._expand_word(w)[0]))) in ("creds", "system", "catastrophic")]
        elif name == "dd":
            for t, w in zip(pa.tokens, pa.words[1:]):
                if t.startswith("of="):
                    words.append(Word(text=t[3:], raw=t[3:]))
        elif name == "curl":
            for f in ("-o", "--output"):
                if f in pa.flag_values:
                    words.append(Word(text=pa.flag_values[f], raw=pa.flag_values[f]))
        elif name == "wget":
            for f in ("-O", "--output-document"):
                if f in pa.flag_values:
                    words.append(Word(text=pa.flag_values[f], raw=pa.flag_values[f]))
        for f in ("-t", "--target-directory"):
            if f in pa.flag_values and name in ("cp", "mv", "install", "ln"):
                words.append(Word(text=pa.flag_values[f], raw=pa.flag_values[f]))
        for w in words:
            if name == "dd" or not w.text.startswith("-"):
                self._check_write_word(w, skip_system=name in ("rm", "dd", "shred", "unlink"))
        if name == "mv":
            self._check_mv_sources(pa)

    def _check_mv_sources(self, pa: ParsedArgv) -> None:
        """`mv ~ /tmp/x` and `mv ~/* /tmp/` take the home directory (or /) away exactly as `rm` would, without deleting a byte."""
        targeted = bool({"-t", "--target-directory"} & set(pa.flag_values))
        srcs = list(pa.pos_words) if targeted else list(pa.pos_words[:-1])
        for w in srcs:
            if w.text.startswith("-"):
                continue
            text, dyn = self._expand_word(w)
            if dyn or not text:
                continue
            if w.glob:
                if self._glob_empties_root(self._abs(text)):
                    self.emit("fs-rm-catastrophic", f"mv {w.raw or w.text}")
                continue
            ap = self._abs(text)
            if self._classify(ap) == "catastrophic":
                self.emit("fs-rm-catastrophic", f"mv {ap}")

    # ----------------------------------------------------------- pipelines
    _APPLESCRIPT_SHELL = re.compile(r'(?is)do\s+shell\s+script\s+"((?:[^"\\]|\\.)*)"')
    _JXA_SHELL = re.compile(r"(?is)doShellScript\(\s*(?:\"((?:[^\"\\]|\\.)*)\"|'((?:[^'\\]|\\.)*)')")

    def _h_osascript(self, pa: ParsedArgv, depth: int) -> None:
        """AppleScript and JXA can run shell commands. Analyse the command strings we can see."""
        scripts: List[str] = []
        toks = pa.tokens
        for i, t in enumerate(toks):
            if t == "-e" and i + 1 < len(toks):
                scripts.append(toks[i + 1])
        text = "\n".join(scripts)
        for m in self._APPLESCRIPT_SHELL.finditer(text):
            self._walk(m.group(1).replace('\\"', '"').replace("\\\\", "\\"), depth + 1)
        for m in self._JXA_SHELL.finditer(text):
            self._walk((m.group(1) or m.group(2) or "").replace("\\\"", '"'), depth + 1)

    def _h_pipe_to_shell(self, pa: ParsedArgv, cmds: Optional[List[Cmd]], idx: int) -> None:
        name = pa.name
        is_shell = name in SHELLS
        is_interp = name in INTERPRETERS
        if cmds is not None and idx > 0 and cmds[idx].pipe_in and (is_shell or is_interp):
            has_c = any(re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", t) for t in pa.tokens) if is_shell else False
            reads_stdin = (not pa.pos) or pa.pos == ["-"] or "-s" in pa.flags
            if not has_c and reads_stdin:
                j = idx - 1
                while j >= 0:  # walk back through the whole pipeline, e.g. curl | tee f | sh
                    prev_norm, _m = strip_wrappers(cmds[j].argv)
                    if prev_norm and cmd_name(prev_norm[0].text) in DOWNLOADERS:
                        self.emit("net-pipe-to-shell", f"{prev_norm[0].text} ... | {name}")
                        break
                    if prev_norm and _is_decoder(prev_norm):
                        self.emit("decoded-to-shell", f"{' '.join(w.text for w in prev_norm)[:60]} | {name}")
                        if is_shell:
                            self._walk_decoded(cmds, j)
                    if not cmds[j].pipe_in:
                        break
                    j -= 1
        if is_shell or name in ("eval", "source", "."):
            for w in pa.pos_words:
                for sub in w.subs:
                    for c in parse(sub):
                        n, _m = strip_wrappers(c.argv)
                        if n and cmd_name(n[0].text) in DOWNLOADERS:
                            self.emit("net-pipe-to-shell", f"{name} <(...{n[0].text}...)")
            if is_shell:  # `bash deploy.sh "$(... | base64 -d)"` passes data, `bash -c "$(... | base64 -d)"` runs it
                code = [w for f, w in zip(pa.words, pa.words[1:]) if re.fullmatch(r"-[A-Za-z]*c", f.text)] + pa.pos_words[:1]
            else:
                code = pa.words[1:]
            for w in code:
                for sub in w.subs:
                    if self._decodes(sub):
                        self.emit("decoded-to-shell", f"{name} with decoded text")
                        inner = parse(sub)
                        self._walk_decoded(inner, len(inner) - 1)
            for w in pa.words[1:]:
                for sub in w.subs:
                    for c in parse(sub):
                        n, _m = strip_wrappers(c.argv)
                        if n and cmd_name(n[0].text) in DOWNLOADERS:
                            self.emit("net-pipe-to-shell", f"{name} with output of {n[0].text}")

        if is_interp and not is_shell:
            code = [w for f, w in zip(pa.words, pa.words[1:]) if f.text in ("-c", "-e", "--eval", "-r")]
            if len(pa.words) > 1 and pa.words[1].text.startswith("<("):
                code.append(pa.words[1])
            for w in code:
                for sub in w.subs:
                    if self._decodes(sub):
                        self.emit("decoded-to-shell", f"{name} with decoded code")
                    if any(n in DOWNLOADERS for n in self._sub_names(sub)):
                        self.emit("net-pipe-to-shell", f"{name} with downloaded code")

    @staticmethod
    def _decodes(sub: str) -> bool:
        for c in parse(sub):
            n, _m = strip_wrappers(c.argv)
            if n and _is_decoder(n):
                return True
        return False

    def _walk_decoded(self, cmds: List[Cmd], j: int) -> None:
        """`echo BASE64 | base64 -d | sh`: the text is right there, so decode it and judge what would run."""
        dec, _m = strip_wrappers(cmds[j].argv)
        if j < 0 or not dec or cmd_name(dec[0].text) not in ("base64", "gbase64"):
            return
        here = [w.text for op, w in cmds[j].redirects if op == "<<<"] + cmds[j].heredocs
        src, _m = strip_wrappers(cmds[j - 1].argv) if j > 0 else ([], {})
        if here:
            blob = here[-1][:MAX_SCRIPT_BYTES]
        elif src and cmd_name(src[0].text) in ("echo", "printf"):
            blob = "".join(w.text for w in src[1:] if not re.fullmatch(r"-[neE]+|%s(?:\\n)?", w.text))[:MAX_SCRIPT_BYTES]
        else:
            return
        try:
            text = base64.b64decode(re.sub(r"\s|\\n", "", blob) + "==", validate=False).decode("utf-8", errors="replace")
        except (ValueError, binascii.Error):
            return
        self._decode_depth += 1
        try:
            if self._decode_depth <= 5:
                self._walk(text, 1)
        finally:
            self._decode_depth -= 1

    # --------------------------------------------------------------- stdin
    def _note_input(self, ap: str, data: bytes) -> None:
        """An approval covers the script or SQL file as it was read here, not whatever is in it later."""
        self.inputs[ap] = hashlib.sha256(data).hexdigest()

    def _read_text(self, path: str, limit: int = 2_000_000) -> Optional[str]:
        ap = self._abs(self._tilde(path))
        try:
            if not os.path.isfile(ap) or os.path.getsize(ap) > limit:
                return None
            with open(ap, "rb") as fh:
                data = fh.read(limit)
        except OSError:
            return None
        self._note_input(ap, data)
        if b"\0" in data[:1024]:
            return None
        return data.decode("utf-8", errors="replace")

    def _stdin_texts(self, cmd: Optional[Cmd], cmds: Optional[List[Cmd]], idx: int) -> Tuple[List[str], List[str]]:
        texts: List[str] = []
        unreadable: List[str] = []
        if cmd is None:
            return texts, unreadable
        texts.extend(cmd.heredocs)
        for op, w in cmd.redirects:
            if op == "<<<":
                texts.append(w.text)
            elif op == "<":
                content = self._read_text(w.text)
                if content is None:
                    unreadable.append(w.text)
                else:
                    texts.append(content)
        if cmd.pipe_in and cmds is not None and idx > 0:
            prev = cmds[idx - 1]
            pn, _m = strip_wrappers(prev.argv)
            if pn:
                name = cmd_name(pn[0].text)
                if name in ("echo", "printf"):
                    said = [w.text for w in pn[1:]]
                    flags = list(itertools.takewhile(lambda t: name == "echo" and re.fullmatch(r"-[neE]+", t), said))
                    text = " ".join(said[len(flags):])
                    texts.append(_unescape(text) if name == "printf" or any("e" in f for f in flags) else text)
                elif name == "cat":
                    for w in pn[1:]:
                        if not w.text.startswith("-"):
                            content = self._read_text(w.text)
                            if content is not None:
                                texts.append(content)
                    texts.extend(prev.heredocs)
        return texts, unreadable

    # ---------------------------------------------------- shells and scripts
    def _h_shell(self, pa: ParsedArgv, stdin_texts: List[str], depth: int) -> None:
        toks = pa.tokens
        payload: Optional[str] = None
        for i, t in enumerate(toks):
            if t.startswith("-") and not t.startswith("--") and "c" in t[1:] and t[1:].isalpha():
                if i + 1 < len(toks):
                    payload = toks[i + 1]
                break
            if not t.startswith("-"):
                break
        if payload is not None:
            self._walk(payload, depth + 1)
        elif pa.pos:
            self._follow_script(pa.pos[0], depth)
        for text in stdin_texts:
            self._walk(text, depth + 1)

    def _follow_script(self, path: str, depth: int) -> None:
        if depth + 1 > MAX_DEPTH:
            self.emit("analysis-limit-exceeded", f"nesting deeper than {MAX_DEPTH}")
            return
        ap = self._abs(self._tilde(path))
        if ap in self._downloaded:
            self.emit("net-pipe-to-shell", f"downloaded in this command, then executed: {path}")
        if ap in self._decoded:
            self.emit("decoded-to-shell", f"decoded in this command, then executed: {path}")
        try:
            if not os.path.isfile(ap) or os.path.getsize(ap) > MAX_SCRIPT_BYTES:
                return
            with open(ap, "rb") as fh:
                data = fh.read(MAX_SCRIPT_BYTES)
        except OSError:
            return
        self._note_input(ap, data)
        if b"\0" in data[:1024]:
            return
        text = data.decode("utf-8", errors="replace")
        first = text.split("\n", 1)[0]
        if first.startswith("#!"):
            interp = cmd_name(first[2:].strip().split()[-1] if "env" in first else first[2:].strip().split()[0])
            if interp in INTERPRETERS:
                self._script_depth += 1
                try:
                    self._scan_code_text(text)
                finally:
                    self._script_depth -= 1
                return
        self._script_depth += 1
        try:
            self._walk(text, depth + 1)
        finally:
            self._script_depth -= 1

    # ---------------------------------------------------------- interpreters
    def _h_interpreter(self, pa: ParsedArgv, stdin_texts: List[str]) -> None:
        toks = pa.tokens
        code: List[str] = []
        for i, t in enumerate(toks):
            if t in ("-c", "-e", "-r", "--eval", "-p", "--print", "-E") and i + 1 < len(toks):
                code.append(toks[i + 1])
        code.extend(stdin_texts)
        if not code and pa.pos:
            if self._abs(self._tilde(pa.pos[0])) in self._downloaded:
                self.emit("net-pipe-to-shell", f"downloaded in this command, then executed: {pa.pos[0]}")
            if self._abs(self._tilde(pa.pos[0])) in self._decoded:
                self.emit("decoded-to-shell", f"decoded in this command, then executed: {pa.pos[0]}")
            script = self._read_text(pa.pos[0], MAX_SCRIPT_BYTES)
            if script is not None:
                self._script_depth += 1
                try:
                    self._scan_code_text(script)
                finally:
                    self._script_depth -= 1
        for c in code:
            self._scan_code_text(c)

    def _scan_code_text(self, text: str) -> None:
        text = text[:sqlscan.MAX_TEXT]
        if "kneepad" in text and _OWN_API_RE.search(text) and re.search(r"\b(?:import|from)\s+kneepad\b|['\"]kneepad", text):
            self.emit("kneepad-self-approve", "code that calls Kneepad's own approval or policy functions")
        elif "kneepad" in text and _SELF_APPROVE_RE.search(text) and _CODE_RUN_RE.search(text):
            self.emit("kneepad-self-approve", "code that runs the approval command")
        elif _CODE_WRITE_RE.search(text) and (_OWN_DIR_RE.search(text) or kneepad_home().replace("\\", "/") in re.sub(r"\\+", "/", text)):
            self.emit("kneepad-self-weaken", "code that writes in Kneepad's own directory")
        for m in _STRING_LITERAL_RE.finditer(text):
            lit = next((g for g in m.groups() if g), "")
            if lit:
                self._scan_sql_like(lit)
                self._scan_redis_like(lit)
                self._code_credential(lit, text)
        if self._script_depth == 0 and _CODE_DECODE_RE.search(text) and _CODE_RUN_RE.search(text):
            self.emit("decoded-to-shell", "code that decodes text and runs it")
        self._scan_mongo_like(text)
        if _CODE_RM_RE.search(text) or _CODE_RMTREE_RE.search(text):
            self.emit("fs-rm-catastrophic", "code deletes / or ~")
        for m in _CODE_DELETE_RE.finditer(text):
            if m.group(2):
                self._rm_one(self.home, True, [])
            elif m.group(1) and "\\" not in m.group(1).replace("\\\\", ""):  # an escape sequence is not a path we can judge
                self._rm_one(m.group(1).replace("\\\\", "\\"), True, [])

    def _code_credential(self, lit: str, text: str) -> None:
        """``open(os.path.expanduser('~/.aws/credentials'))`` and ``Path.home() / '.aws/credentials'``."""
        lit = re.sub(r"^\$\{?HOME\}?", "~", lit)
        if len(lit) > 300 or "\n" in lit or not ("/" in lit or lit.startswith(".")):
            return
        path = lit if lit.startswith(("~", "/")) or ":" in lit[:3] else ("~/" + lit.lstrip("/") if _CODE_HOME_RE.search(text) else "")
        why = envaware.credential_file(self, path, ENV_EXAMPLE_SUFFIXES) if path else ""
        if why:
            self.emit("credential-read", f"code that names {why}"[:200])

    def _scan_sql_like(self, text: str) -> None:
        for kind, snippet in sqlscan.scan_sql(text):
            self.emit(SQL_KIND_TO_RULE[kind], snippet)

    def _scan_mongo_like(self, text: str) -> None:
        for kind, snippet in sqlscan.scan_mongo(text):
            self.emit(kind, snippet)

    def _scan_redis_like(self, text: str) -> None:
        for kind, snippet in sqlscan.scan_redis(text):
            self.emit(kind, snippet)

    # ------------------------------------------------------------ db clients
    def _h_db(self, pa: ParsedArgv, stdin_texts: List[str], unreadable: List[str]) -> None:
        name = pa.name
        texts = list(pa.tokens) + list(stdin_texts)
        files: List[str] = []
        if name in ("psql", "cqlsh", "sqlcmd", "usql", "isql"):
            for f in ("-f", "--file", "-i"):
                if f in pa.flag_values:
                    files.append(pa.flag_values[f])
        if name in ("mysql", "mariadb", "mongosh", "mongo", "duckdb", "sqlite3"):
            for t in pa.tokens:
                if t.startswith("--file="):
                    files.append(t.split("=", 1)[1])
        if name in MONGO_CLIENTS:
            files.extend(p for p in pa.pos if p.endswith(".js"))
        for f in files:
            content = self._read_text(f)
            if content is None:
                self.emit("sql-file-uninspectable", f)
            else:
                texts.append(content)
                self._db_texts.append(content)
        for f in unreadable:
            self.emit("sql-file-uninspectable", f)
        for t in texts:
            if name in SQL_CLIENTS:
                self._scan_sql_like(t)
            elif name in MONGO_CLIENTS:
                self._scan_mongo_like(t)
            elif name in REDIS_CLIENTS:
                self._scan_redis_like(t)

    # --------------------------------------------------------------- runners
    def _h_terminal(self, pa: ParsedArgv, depth: int) -> None:
        """Programs that run another command in a terminal of its own."""
        name, toks, words = pa.name, pa.tokens, pa.words
        if name == "script":
            for i, t in enumerate(toks[:-1]):
                if t == "--command" or re.fullmatch(r"-[a-zA-Z]*c", t):
                    self._walk(toks[i + 1], depth + 1)
                    return
            if len(pa.pos_idx) > 1:  # BSD and macOS: script FILE COMMAND ARGS
                self._analyze_words(words[pa.pos_idx[1]:], depth + 1)
        elif name == "tmux":
            for i, t in enumerate(toks):
                if t in _TMUX_RUN:
                    self._walk(" ".join(x for x in toks[i + 1:] if not x.startswith("-") and x not in ("Enter", "C-m")), depth + 1)
                    return
        elif name == "screen":
            if "stuff" in toks:
                self._walk(" ".join(toks[toks.index("stuff") + 1:]).replace("\\n", "\n"), depth + 1)
            elif pa.pos_idx:
                start = next((i for i in range(1, len(words)) if not words[i].text.startswith("-") and words[i - 1].text not in ("-S", "-t", "-T", "-h", "-e", "-c", "-s", "-p", "-dmS", "-DmS")), None)
                if start is not None:
                    self._analyze_words(words[start:], depth + 1)
        elif name == "socat":
            for m in re.finditer(r"(?i)\b(?:EXEC|SYSTEM|SHELL):[\"']?([^,\"'\n]{1,2000})", " ".join(toks)[:REGEX_INPUT_CAP]):
                self._walk(m.group(1), depth + 1)
        else:
            for m in re.finditer(r"\bspawn\s+(?:-\S+\s+)*([^;\n]{1,2000})", " ".join(toks)[:REGEX_INPUT_CAP]):
                self._walk(m.group(1), depth + 1)

    def _h_runners(self, pa: ParsedArgv, depth: int) -> None:
        name = pa.name
        words = pa.words
        if name in RUNNERS and pa.pos and pa.pos[0] in RUNNERS[name]:
            for i, w in enumerate(words[1:], start=1):
                if w.text == pa.pos[0]:
                    self._analyze_words(words[i + 1:], depth + 1)
                    break
        elif name == "uv" and pa.pos[:2] == ["tool", "run"] and len(pa.pos_idx) > 2:
            self._analyze_words(words[pa.pos_idx[2]:], depth + 1)
        elif name == "ssh" and len(pa.pos_idx) >= 1:
            rest = words[pa.pos_idx[0] + 1:]
            if rest:
                self._walk(" ".join(w.text for w in rest), depth + 1)
        elif name in ("docker", "podman", "docker-compose"):
            pos = pa.pos
            for i, p in enumerate(pos[:3]):
                if p in ("exec", "run") and len(pa.pos_idx) > i + 1:
                    rest = words[pa.pos_idx[i + 1] + 1:]
                    if rest:
                        self._analyze_words(rest, depth + 1)
                    break
            ep = pa.flag_values.get("--entrypoint")
            if ep:
                self._walk(ep, depth + 1)
        elif name == "kubectl" and pa.pos and pa.pos[0] in ("exec", "run", "debug"):
            for i, w in enumerate(words[1:], start=1):
                if w.text == "--":
                    self._analyze_words(words[i + 1:], depth + 1)
                    break
        elif name == "su":
            toks = pa.tokens
            for i, t in enumerate(toks):
                if t in ("-c", "--command") and i + 1 < len(toks):
                    self._walk(toks[i + 1], depth + 1)
                    break


_BACKUP_FILE = re.compile(r"(?i)(?:\.(?:bak|dump|pgdump|backup|rdb|bson)|(?:backup|dump|snapshot)[^/\\]*\.(?:sql|tar|tgz|zip|gz|zst|xz|7z|db|sqlite3?)|\.sql\.(?:gz|zst|xz|bz2))$")
_BACKUP_DIR = re.compile(r"(?i)^(?:db[-_]?)?(?:backups?|dumps?)$")


def _backup_inside(root: str, budget: int = 3000) -> str:
    """The name of a backup under ``root`` when other data is there too, or an empty string. Looks at a bounded number of entries."""
    if not os.path.isdir(root) or os.path.islink(root) or _BACKUP_DIR.match(os.path.basename(root)):
        return ""  # deleting a backup folder by its own name is a choice, not an accident
    stack, found, other = [root], "", False
    while stack and budget > 0:
        try:
            with os.scandir(stack.pop()) as it:
                for e in it:
                    budget -= 1
                    if budget <= 0:
                        break
                    if e.is_dir(follow_symlinks=False):
                        if _BACKUP_DIR.match(e.name) and os.listdir(e.path):
                            found = found or os.path.relpath(e.path, root)
                        elif e.name not in (".git", "node_modules"):
                            stack.append(e.path)
                    elif _BACKUP_FILE.search(e.name):
                        found = found or os.path.relpath(e.path, root)
                    else:
                        other = True
        except OSError:
            continue
        if found and other:
            return found
    return ""


def _collect_strings(obj: object, path: str, out: List[Tuple[str, str]], budget: List[int]) -> None:
    if budget[0] > MAX_SRC:
        return
    if isinstance(obj, str):
        budget[0] += len(obj)
        out.append((path, obj))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            _collect_strings(v, f"{path}.{k}" if path else str(k), out, budget)
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            _collect_strings(v, f"{path}[{i}]", out, budget)
