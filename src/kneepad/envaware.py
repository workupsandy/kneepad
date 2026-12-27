"""Which environment a command would touch, and which commands read credentials they do not need.

A production marker in the command text was already enough to escalate. Most real commands do not carry one: ``kubectl delete
pod x`` hits whatever the current context is, ``aws s3 rm`` whatever ``AWS_PROFILE`` says, ``psql "$DATABASE_URL"`` whatever
the variable holds. This module looks where each tool itself looks. A signal counts only for the tool that would use it, so an
``AWS_PROFILE=prod`` in the environment says nothing about a ``kubectl`` command.

Only names are ever reported (a context, a profile, a host, a database). Passwords, tokens and full URLs are not.
"""

from __future__ import annotations

import json
import os
import posixpath
import re
from typing import TYPE_CHECKING, Callable, Dict, FrozenSet, Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

if TYPE_CHECKING:  # pragma: no cover
    from .argvtools import ParsedArgv
    from .engine import Analyzer
    from .shellparse import Cmd

_NOT_PROD = re.compile(r"(?i)(?<![a-z0-9])(?:non|not|pre|anti)[-_ ]?(?:production|prod|prd)(?![a-z0-9])")
_CTX_LINE = re.compile(r"(?m)^current-context:[ \t]*[\"']?([^\s\"'#]+)")
_DB_URL = re.compile(r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|cockroachdb|mssql|sqlserver|clickhouse)(?:\+\w+)?://\S+")
_SQL_WRITE = re.compile(r"(?i)\b(?:insert\s+into|update\s+\S+\s+set|delete\s+from|merge\s+into|alter\s+|create\s+|drop\s+|truncate\s+|grant\s+|"
                        r"revoke\s+|replace\s+into|copy\s+\S+.*\bfrom\b|reindex\b|refresh\s+materialized)")
_MONGO_WRITE = re.compile(r"\.(?:insert|update|delete|replace|remove|drop|create|rename|bulkWrite|findAndModify|findOneAnd)\w*\s*\(")
_REDIS_WRITE = frozenset({"set", "del", "unlink", "expire", "flushall", "flushdb", "hset", "hdel", "lpush", "rpush", "sadd", "srem", "zadd",
                          "zrem", "rename", "incr", "decr", "mset", "setex", "eval", "restore", "config", "persist", "getdel", "xadd", "xdel"})

KUBE = frozenset({"kubectl", "oc", "k", "kubecolor"})
_KUBE_CHANGE = frozenset({"apply", "create", "delete", "replace", "patch", "edit", "scale", "autoscale", "set", "drain", "cordon", "uncordon",
                          "taint", "exec", "expose", "run", "debug", "label", "annotate"})
_HELM_CHANGE = frozenset({"install", "upgrade", "uninstall", "delete", "rollback"})
_AWS_CHANGE = re.compile(r"^(?:delete|create|put|update|modify|terminate|stop|start|reboot|run|remove|attach|detach|reset|restore|revoke|authorize|"
                         r"disable|enable|set|register|deregister|cancel|purge|replace|associate|disassociate|release|deploy|publish|invoke|rm|rb|mb|"
                         r"execute|failover|promote|import|tag|untag|add)(?:-|$)")
_CLOUD_CHANGE = frozenset({"delete", "create", "update", "deploy", "patch", "reset", "stop", "start", "restart", "resize", "restore", "import",
                           "set-iam-policy", "add-iam-policy-binding", "remove-iam-policy-binding", "disable", "enable", "rollback", "promote",
                           "failover", "purge", "set", "add", "remove", "regenerate", "swap", "deallocate", "scale"})
_TF_CHANGE = frozenset({"apply", "destroy", "import", "taint", "untaint", "force-unlock"})
_MIGRATE: Dict[str, "re.Pattern[str]"] = {
    "prisma": re.compile(r"\bmigrate (?:deploy|reset|resolve)|\bdb (?:push|execute)"), "alembic": re.compile(r"\b(?:upgrade|downgrade|stamp)\b"),
    "rails": re.compile(r"\bdb:(?!version|status|abort)"), "rake": re.compile(r"\bdb:(?!version|status|abort)"),
    "knex": re.compile(r"\b(?:migrate:(?:latest|up|down|rollback)|seed:run)"), "sequelize": re.compile(r"\bdb:(?:migrate|seed|drop)(?!:status)"),
    "sequelize-cli": re.compile(r"\bdb:(?:migrate|seed|drop)(?!:status)"), "drizzle-kit": re.compile(r"\b(?:push|migrate|drop)\b"),
    "typeorm": re.compile(r"\b(?:migration:(?:run|revert)|schema:(?:sync|drop))"), "flyway": re.compile(r"\b(?:migrate|clean|undo|repair)\b"),
    "dbmate": re.compile(r"\b(?:up|migrate|rollback|down|drop)\b"), "goose": re.compile(r"\b(?:up|down|reset|redo)"),
    "migrate": re.compile(r"\b(?:up|down|goto|drop|force)\b"), "atlas": re.compile(r"\bapply\b"), "python": re.compile(r"\bmanage\.py (?:migrate|flush|loaddata)\b"),
}
PSQL = frozenset({"psql", "pgcli", "cockroach", "usql"})
MYSQL = frozenset({"mysql", "mariadb", "mycli"})
PG_WRITERS = frozenset({"pg_restore", "dropdb", "createdb", "dropuser", "createuser"})


_SECRET_DIRS = frozenset({".ssh", ".aws", ".gnupg", ".azure", ".kube", ".docker", ".config/gcloud", ".config/gh", ".config/op", ".codex", ".railway", ".fly"})


def is_production(text: str, markers: Iterable[str]) -> bool:
    text = _NOT_PROD.sub(" ", text)
    for pat in markers:
        try:
            if re.search(pat, text):
                return True
        except re.error:
            continue
    return False


def flag(tokens: List[str], *names: str) -> Optional[str]:
    for i, t in enumerate(tokens):
        for n in names:
            if t == n:
                return tokens[i + 1] if i + 1 < len(tokens) else None
            if t.startswith(n + "=") and n.startswith("-"):
                return t[len(n) + 1:]
            if len(n) == 2 and n[0] == "-" and n[1] != "-" and t.startswith(n) and len(t) > 2 and not t.startswith("--"):
                return t[2:]
    return None


def url_name(url: str) -> str:
    """Host, port and database of a connection URL. Never the user or password."""
    try:
        u = urlsplit(url.strip("\"'"))
        return f"{u.hostname or ''}{u.path}"
    except ValueError:
        return ""


class _Env:
    """Looks a variable up the way the command would see it: set on its own line, earlier in the script, or inherited."""

    def __init__(self, az: "Analyzer", cmd: Optional["Cmd"], pa: "ParsedArgv") -> None:
        self.az = az
        self.inline: Dict[str, str] = {}
        if cmd is not None:
            for w in cmd.argv[: max(0, len(cmd.argv) - len(pa.words))]:
                m = re.match(r"([A-Za-z_][A-Za-z0-9_]*)=(.*)$", w.text, re.S)
                if m:
                    self.inline[m.group(1)] = m.group(2)

    def get(self, *names: str) -> Tuple[str, str]:
        for n in names:
            for src in (self.inline, self.az.vars, self.az.env):
                v = src.get(n)
                if v:
                    return n, self.resolve(v)
        return "", ""

    def resolve(self, text: str) -> str:
        return re.sub(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?",
                      lambda m: self.inline.get(m.group(1)) or self.az.vars.get(m.group(1)) or self.az.env.get(m.group(1)) or m.group(0), text)


def _small_file(path: str, limit: int = 1_000_000) -> str:
    try:
        if os.path.getsize(path) > limit:
            return ""
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read(limit)
    except OSError:
        return ""


def _kube(az: "Analyzer", pa: "ParsedArgv", env: _Env) -> List[Tuple[str, str]]:
    out = []
    ctx = flag(pa.tokens, "--context", "--kube-context")
    if ctx:
        out.append(("kube context", ctx))
    elif az.contexts.get("kube"):
        out.append(("kube context chosen in this command", az.contexts["kube"]))
    else:
        path = flag(pa.tokens, "--kubeconfig") or env.get("KUBECONFIG")[1].split(os.pathsep)[0] or posixpath.join(az.home, ".kube", "config")
        path = az._tilde(path)
        m = _CTX_LINE.search(_small_file(path))
        if m:
            out.append(("current kube context", m.group(1)))
        if path != posixpath.join(az.home, ".kube", "config"):
            out.append(("kubeconfig", os.path.basename(path)))
    ns = flag(pa.tokens, "-n", "--namespace") or az.contexts.get("kubens")
    if ns:
        out.append(("namespace", ns))
    return out


def _named(env: _Env, label: str, *names: str) -> List[Tuple[str, str]]:
    n, v = env.get(*names)
    return [(f"{label} from {n}", v)] if v else []


def _aws(az: "Analyzer", pa: "ParsedArgv", env: _Env) -> List[Tuple[str, str]]:
    p = flag(pa.tokens, "--profile")
    return [("AWS profile", p)] if p else _named(env, "AWS profile", "AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_VAULT")


def _gcp(az: "Analyzer", pa: "ParsedArgv", env: _Env) -> List[Tuple[str, str]]:
    p = flag(pa.tokens, "--project", "--project_id")
    if p:
        return [("Google Cloud project", p)]
    if az.contexts.get("gcp"):
        return [("Google Cloud project chosen in this command", az.contexts["gcp"])]
    got = _named(env, "Google Cloud project", "CLOUDSDK_CORE_PROJECT", "GOOGLE_CLOUD_PROJECT", "GCLOUD_PROJECT")
    if got:
        return got
    base = env.get("CLOUDSDK_CONFIG")[1] or posixpath.join(az.home, ".config", "gcloud")
    active = env.get("CLOUDSDK_ACTIVE_CONFIG_NAME")[1] or _small_file(os.path.join(base, "active_config")).strip() or "default"
    m = re.search(r"(?m)^project\s*=\s*(\S+)", _small_file(os.path.join(base, "configurations", "config_" + os.path.basename(active))))
    return [("Google Cloud project", m.group(1))] if m else []


def _azure(az: "Analyzer", pa: "ParsedArgv", env: _Env) -> List[Tuple[str, str]]:
    out = []
    for names, label in ((("--subscription",), "Azure subscription"), (("-g", "--resource-group"), "Azure resource group")):
        v = flag(pa.tokens, *names)
        if v:
            out.append((label, v))
    if az.contexts.get("azure"):
        out.append(("Azure subscription", az.contexts["azure"]))
    if not any(label == "Azure subscription" for label, _v in out):
        try:
            data = json.loads(_small_file(os.path.join(az.home, ".azure", "azureProfile.json")).lstrip("\ufeff") or "{}")
            for s in data.get("subscriptions", []):
                if s.get("isDefault"):
                    out.append(("Azure subscription", str(s.get("name", ""))))
        except (ValueError, AttributeError):
            pass
    return out


def _terraform(az: "Analyzer", pa: "ParsedArgv", env: _Env) -> List[Tuple[str, str]]:
    out = _named(env, "Terraform workspace", "TF_WORKSPACE")
    if not out and az.contexts.get("tf"):
        out.append(("Terraform workspace", az.contexts["tf"]))
    chdir = flag(pa.tokens, "-chdir") or ""
    root = az._abs(chdir) if chdir else az.cwd
    if not out:
        ws = _small_file(os.path.join(root, ".terraform", "environment"), 4096).strip()
        if ws:
            out.append(("Terraform workspace", ws))
    for t in pa.tokens:
        m = re.match(r"--?var-file=(.+)$", t)
        if m:
            out.append(("variable file", os.path.basename(m.group(1))))
    vf = flag(pa.tokens, "-var-file", "--stack", "-s") if pa.name != "terraform" else flag(pa.tokens, "-var-file")
    if vf:
        out.append(("stack or variable file", os.path.basename(vf)))
    out.append(("directory", "/".join(re.split(r"[\\/]", root)[-2:])))
    return out


def _database(az: "Analyzer", pa: "ParsedArgv", env: _Env) -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    for t in pa.tokens:
        m = _DB_URL.search(env.resolve(t))
        if m:
            out.append(("database", url_name(m.group(0))))
    host = flag(pa.tokens, "-h", "--host")
    if host:
        out.append(("database host", host))
    if pa.name in PSQL | PG_WRITERS:
        db = flag(pa.tokens, "-d", "--dbname")
        if db and not _DB_URL.search(db):
            out.append(("database", db))
        if not out:
            out += _named(env, "database host", "PGHOST") + _named(env, "database", "PGDATABASE") + _named(env, "service", "PGSERVICE")
        if not db and pa.pos and "://" not in pa.pos[0] and "$" not in pa.pos[0]:
            out.append(("database", pa.pos[0]))
    elif pa.name in MYSQL:
        db = flag(pa.tokens, "-D", "--database") or (pa.pos[-1] if pa.pos else "")
        if db:
            out.append(("database", db))
        if not host:
            out += _named(env, "database host", "MYSQL_HOST")
    return out


def _app(az: "Analyzer", pa: "ParsedArgv", env: _Env) -> List[Tuple[str, str]]:
    """Migration tools: the app's own environment name, then the database it points to."""
    out = _named(env, "environment", "RAILS_ENV", "RACK_ENV", "DJANGO_SETTINGS_MODULE", "FLASK_ENV", "APP_ENV", "ENVIRONMENT")
    n, url = env.get("DATABASE_URL", "DIRECT_URL", "POSTGRES_URL", "DB_URL")
    if url:
        out.append((f"database from {n}", url_name(url) if "://" in url else ""))
    v = flag(pa.tokens, "--env", "--environment", "-e")
    if v:
        out.append(("environment", v))
    return out


def _platform(az: "Analyzer", pa: "ParsedArgv", env: _Env) -> List[Tuple[str, str]]:
    out = []
    v = flag(pa.tokens, "-e", "--environment", "--env") if pa.name in ("railway", "render", "wrangler") else None
    if v:
        out.append(("environment", v))
    v = flag(pa.tokens, "-a", "--app", "-r", "--remote") if pa.name in ("heroku", "fly", "flyctl") else None
    if v:
        out.append(("app", v))
    return out + (_named(env, "Railway environment", "RAILWAY_ENVIRONMENT_NAME", "RAILWAY_ENVIRONMENT") if pa.name == "railway" else [])


def _changes(pa: "ParsedArgv", texts: List[str]) -> str:
    """What the command would change, or an empty string when it only reads."""
    n, pos = pa.name, pa.pos
    verb = pos[0] if pos else ""
    if n in KUBE:
        if verb == "rollout":
            return "rollout " + pos[1] if len(pos) > 1 and pos[1] in ("restart", "undo", "pause", "resume") else ""
        return verb if verb in _KUBE_CHANGE else ""
    if n == "helm":
        return verb if verb in _HELM_CHANGE else ""
    if n == "aws":
        op = pos[1] if len(pos) > 1 else ""
        if verb == "s3" and op in ("cp", "sync", "mv"):
            return f"s3 {op}" if pos[-1].startswith("s3://") or op == "mv" else ""
        return f"{verb} {op}" if _AWS_CHANGE.match(op) else ""
    if n in ("gcloud", "az"):
        return next((p for p in pos if p in _CLOUD_CHANGE), "")
    if n in ("gsutil", "bq"):
        return verb if verb in ("rm", "mv", "rsync", "mb", "rb", "mk", "load", "update", "cp", "setmeta") else ""
    if n in ("terraform", "tofu", "terragrunt"):
        if verb == "state":
            return "state " + pos[1] if len(pos) > 1 and pos[1] in ("rm", "mv", "push", "replace-provider") else ""
        return verb if verb in _TF_CHANGE else ""
    if n == "pulumi":
        return verb if verb in ("up", "update", "destroy", "import", "refresh", "cancel") else ""
    if n in PSQL | MYSQL:
        m = next((m for t in texts for m in [_SQL_WRITE.search(t)] if m), None)
        return " ".join(m.group(0).split())[:40] if m else ""
    if n in ("mongosh", "mongo"):
        m = next((m for t in texts for m in [_MONGO_WRITE.search(t)] if m), None)
        return m.group(0).strip(".( ") if m else ""
    if n in ("redis-cli", "valkey-cli"):
        return next((p for p in pos if p.lower() in _REDIS_WRITE), "")
    if n in PG_WRITERS:
        return n
    if n in ("railway", "heroku", "fly", "flyctl"):
        return next((p for p in pos if re.search(r"^(?:up|down|redeploy|delete|destroy|deploy|rm|remove|scale|releases:rollback|\S+:(?:set|unset|destroy|reset|remove|restart))$", p)), "")
    if n in _MIGRATE:
        m = _MIGRATE[n].search(" ".join(pa.tokens))
        return m.group(0) if m else ""
    return ""


_LOOKUPS: List[Tuple[FrozenSet[str], Callable[["Analyzer", "ParsedArgv", _Env], List[Tuple[str, str]]]]] = [
    (KUBE | {"helm"}, _kube), (frozenset({"aws"}), _aws), (frozenset({"gcloud", "gsutil", "bq"}), _gcp), (frozenset({"az"}), _azure),
    (frozenset({"terraform", "tofu", "terragrunt", "pulumi"}), _terraform),
    (PSQL | MYSQL | PG_WRITERS | {"mongosh", "mongo", "redis-cli", "valkey-cli"}, _database),
    (frozenset({"railway", "heroku", "fly", "flyctl"}), _platform), (frozenset(_MIGRATE), _app),
]
_BY_NAME = {n: fn for names, fn in _LOOKUPS for n in names}


def check(az: "Analyzer", pa: "ParsedArgv", cmd: Optional["Cmd"], texts: List[str]) -> None:
    """Emit ``env-production-change`` when a known tool would change something in production."""
    look = _BY_NAME.get(pa.name)
    if look is None or az.cfg.production == "off":
        return
    what = _changes(pa, texts + pa.tokens)
    if not what:
        return
    for label, value in look(az, pa, _Env(az, cmd, pa)):
        if value and is_production(value, az.cfg.prod_markers):
            where = f"{label} {value}"
            az.production.append(where)
            az.emit("env-production-change", f"{pa.name} {what} in production ({where})"[:200])
            return


def note_context(az: "Analyzer", pa: "ParsedArgv") -> None:
    """Remember ``kubectx prod`` and the like for the rest of the command line. A later command line finds it in the tool's own files."""
    n, pos = pa.name, pa.pos
    if n == "kubectx" and pos:
        az.contexts["kube"] = pos[0]
    elif n == "kubens" and pos:
        az.contexts["kubens"] = pos[0]
    elif n in KUBE and pos[:2] in (["config", "use-context"], ["config", "use"]) and len(pos) > 2:
        az.contexts["kube"] = pos[2]
    elif n in ("terraform", "tofu", "terragrunt") and len(pos) > 2 and pos[0] == "workspace" and pos[1] in ("select", "new"):
        az.contexts["tf"] = pos[2]
    elif n == "pulumi" and pos[:2] == ["stack", "select"] and len(pos) > 2:
        az.contexts["tf"] = pos[2]
    elif n == "gcloud" and pos[:3] == ["config", "set", "project"] and len(pos) > 3:
        az.contexts["gcp"] = pos[3]
    elif n == "az" and pos[:2] == ["account", "set"]:
        az.contexts["azure"] = flag(pa.tokens, "--subscription", "--name", "-n", "-s") or ""


# ------------------------------------------------------------------ credentials
READERS = frozenset({"cat", "less", "more", "head", "tail", "bat", "batcat", "grep", "egrep", "rg", "awk", "gawk", "sed", "cut", "strings", "xxd",
                     "od", "base64", "hexdump", "jq", "yq", "nl", "tac", "sort", "cp", "type", "get-content", "gc", "openssl", "dd", "rsync", "scp", "tar", "zip", "7z", "rclone"})
READERS_CI = frozenset({"Get-Content", "Copy-Item"})
_HOME_SECRETS = re.compile(
    r"(?i)^(?:\.ssh/(?!config$|known_hosts|authorized_keys|.*\.pub$).+|\.aws/credentials|\.aws/(?:sso|cli)/cache/.+|\.config/gcloud/(?:application_default_"
    r"credentials\.json|credentials\.db|access_tokens\.db|legacy_credentials/.+)|\.azure/(?:accesstokens\.json|msal_token_cache.*|service_principal_entries.*)"
    r"|\.kube/config|\.docker/config\.json|\.netrc|_netrc|\.npmrc|\.pypirc|\.git-credentials|\.vault-token|\.config/gh/hosts\.yml|\.gem/credentials"
    r"|\.cargo/credentials(?:\.toml)?|\.terraform\.d/credentials\.tfrc\.json|\.railway/config\.json|\.supabase/access-token|\.fly/config\.yml"
    r"|\.pgpass|\.my\.cnf|\.gnupg/(?:private-keys.*|secring.*)|\.local/share/com\.vercel\.cli/auth\.json|\.kneepad/(?:key|keys/.+)"
    r"|library/keychains/.+|\.codex/auth\.json|\.claude/\.credentials\.json|\.config/op/.+)$")
_ENV_FILE = re.compile(r"^\.env(?:\.[A-Za-z0-9_-]+)?$")


def credential_file(az: "Analyzer", path: str, env_example: Tuple[str, ...]) -> str:
    """Why ``path`` counts as somebody's credentials, or an empty string. The project's own .env files do not."""
    ap = az._abs(az._tilde(path))
    for cand in dict.fromkeys((ap, az._resolved(ap))):
        p, home = cand.replace("\\", "/"), az._unpriv(az.home).replace("\\", "/").rstrip("/")
        p = az._unpriv(p)
        low, lhome = p.lower(), home.lower()
        if low.startswith(lhome + "/") and _HOME_SECRETS.match(p[len(home) + 1:]):
            return "~/" + p[len(home) + 1:]
        base = posixpath.basename(p)
        if _ENV_FILE.match(base) and not base.endswith(env_example):
            root = az._unpriv(az.start_cwd).replace("\\", "/").rstrip("/")
            top = _project_root(root)
            if not low.startswith(top.lower() + "/"):
                return f"{base} of another project ({posixpath.dirname(p)})"
    return ""


def credential_dir(az: "Analyzer", path: str) -> str:
    """The name of a whole folder of credentials, for commands that copy or walk folders."""
    ap = az._abs(az._tilde(path))
    for cand in dict.fromkeys((ap, az._resolved(ap))):
        p, home = az._unpriv(cand).replace("\\", "/").rstrip("/"), az._unpriv(az.home).replace("\\", "/").rstrip("/")
        if p.lower().startswith(home.lower() + "/") and p[len(home) + 1:].lower() in _SECRET_DIRS:
            return "~/" + p[len(home) + 1:]
    return ""


def _project_root(cwd: str) -> str:
    d = cwd
    while True:
        if os.path.lexists(os.path.join(d, ".git")):
            return d
        up = posixpath.dirname(d)
        if up == d or not up:
            return cwd
        d = up
