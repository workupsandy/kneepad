"""Commands for policies, approvals, the MCP gateway, audit work, recovery, packs, the benchmark and evidence."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tomllib
from datetime import datetime, timezone
from typing import Any, List

from . import identity, policy, signing
from .approvals import ApprovalError, ApprovalStore, make_token
from .audit import AuditLog
from .config import load_config
from .util import kneepad_home, printable


def _fail(cmd: str, msg: object, code: int = 1) -> int:
    print(f"kneepad {cmd}: {msg}", file=sys.stderr)
    return code


# Set by the agents in the environment of every command they run.
AGENT_VARS = ("CLAUDECODE", "GEMINI_CLI", "CURSOR_AGENT", "CODEX_SANDBOX")


def _person(cmd: str) -> str:
    """Why this cannot be a person at a terminal, or an empty string. The hook also blocks these commands when an agent runs them."""
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        return f"kneepad {cmd} needs a person at a terminal"
    agent = next((v for v in AGENT_VARS if os.environ.get(v)), "")
    if agent:  # an agent can give itself a terminal with script(1); its commands still carry its environment
        return f"kneepad {cmd} needs a person: this terminal belongs to an agent ({agent} is set). Open your own terminal window"
    return ""


def _confirm(question: str) -> bool:
    return input(f"{question} [y/N] ").strip().lower() == "y"


def _log(event: str, data: dict) -> None:
    try:
        AuditLog().append(event, {**data, "user": identity.user()})
    except OSError as exc:
        print(f"kneepad: warning: could not write the audit log: {exc}", file=sys.stderr)


# ------------------------------------------------------------------------ policy
def _read_payload(path: str) -> dict:
    with open(path, "rb") as fh:
        p = tomllib.load(fh)
    for k in ("issued", "expires"):  # TOML dates are friendlier to write than strings
        if hasattr(p.get(k), "strftime"):
            v = p[k]
            if isinstance(v, datetime):
                v = (v if v.tzinfo else v.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
            p[k] = v.strftime("%Y-%m-%dT%H:%M:%SZ")
    p.setdefault("schema", policy.SCHEMA)
    p.setdefault("issued", policy.timestamp())
    return p


def _unknown_names(body: dict) -> List[str]:
    from .rules import available_packs, load_default_rules, load_packs
    packs = body.get("packs", [])
    ids = {r.id for r in load_default_rules() + load_packs(packs, [])}
    names = [*body.get("mandatory", {}), *body.get("action_overrides", {}), *body.get("disable_rules", [])]
    return [f"rule {n!r}" for n in names if n not in ids] + [f"pack {p!r}" for p in packs if p not in available_packs()]


def _write_or_print(out: str, text: str) -> None:
    if out == "-":
        sys.stdout.write(text)
    else:
        with open(out, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)


TEMPLATE = '''# A Kneepad team policy. Sign it with: kneepad policy sign policy.toml --key policy.key -o policy.json
org = "example"
version = 1                       # raise this every time you sign a change
expires = "{expires}"   # optional; an expired policy is still enforced, with a warning
note = "what changed and why"

[policy]
mode = "enforce"                  # "monitor" records without stopping anything, for a trial
allow_local_relaxation = false    # local settings may only tighten this policy
packs = []                        # see: kneepad pack list
protected_branches = ["main"]
production = "ask"                # changes to production: off, ask or deny

[policy.mandatory]                # nothing local can make these weaker
tf-destroy = "deny"
credential-read = "ask"

[policy.approvals]
allowed = true
max_minutes = 60
require_signed = false            # true: only approvers listed below, with their own keys
break_glass = true
# webhook = "https://hooks.slack.com/services/..."
# webhook_format = "slack"

[policy.approvals.approvers]
# alice = "kneepad-ed25519-public:..."

[policy.audit]
log_all = false
retention_days = 90

[policy.mcp]
deny = []                         # for example ["mcp__*__delete_repository"]
ask = []
unknown = "allow"
'''


def cmd_policy(args) -> int:
    home = kneepad_home()
    c = args.policy_cmd
    d = policy.PolicyDir(policy.system_dir(), system=True) if getattr(args, "system", False) else policy.active_dir(home)
    try:
        if c == "keygen":
            text, kid = signing.generate(args.path)
            print(f"private key: {args.path} (keep it off developers' machines)\npublic key:  {args.path}.pub\n{text}\nkey id: {kid}")
            return 0
        if c == "template":
            _write_or_print(args.out, TEMPLATE.format(expires=policy.timestamp(180)))
            return 0
        if c == "sign":
            p = _read_payload(args.file)
            text = policy.make_bundle(p, [signing.load_private(k) for k in args.key])
            for n in _unknown_names(p["policy"]):
                print(f"warning: this version of Kneepad has no {n}, so naming it has no effect", file=sys.stderr)
            _write_or_print(args.out, text)
            if args.out != "-":
                print(f"signed {p['org']} version {p['version']}: {args.out}")
            return 0
        if c == "verify":
            t = {"org": args.org, "keys": [signing.PUBLIC_PREFIX + signing.load_public(k).hex() for k in args.key], "threshold": args.threshold}
            p, keys = policy.open_bundle(policy.fetch(args.file), t)
            print(f"OK: {p['org']} version {p['version']}, signed by {', '.join(keys)}, expires {p.get('expires') or 'never'}")
            return 0
        if c == "enroll":
            why = "" if args.system or args.yes else _person("policy enroll")
            if why:
                return _fail("policy enroll", why + " (or --yes in a provisioning script)")
            d = policy.PolicyDir(policy.system_dir(), system=True) if args.system else policy.user_dir(home)
            d.enroll(args.org, args.key, args.threshold, args.url or "")
            print(f"enrolled with {args.org} in {d.path}")
            if not args.system:
                print("note: anyone who can write to your home directory can undo this. For machines you manage, use --system as an administrator.")
            _log("policy", {"note": f"enrolled with {args.org}", "path": d.path})
            if args.url:
                return _install(d, args.url)
            print("until a policy is installed, built-in rules apply and local relaxations are ignored: kneepad policy install FILE")
            return 0
        if c == "install":
            return _install(d, args.file)
        if c == "pull":
            t = d.trust()
            if t is None or not t.get("url"):
                return _fail("policy pull", "this machine was enrolled without --url; use kneepad policy install FILE_OR_URL")
            return _install(d, t["url"])
        if c == "rollback":
            old = policy._read(os.path.join(d.path, "history", f"{args.to}.json"))
            t = d.trust()
            if old is None or t is None:
                return _fail("policy rollback", f"version {args.to} is not in this machine's history ({', '.join(map(str, d.history())) or 'none'})")
            p, _k = policy.open_bundle(old, t)
            was = p["version"]
            p.update(version=d.high_water() + 1, issued=policy.timestamp(), note=f"rollback to version {was}: {args.reason}")
            p.pop("trust", None)
            p["expires"] = policy.timestamp(args.expires_days) if args.expires_days else None
            text = policy.make_bundle(p, [signing.load_private(k) for k in args.key])
            _write_or_print(args.out, text)
            print(f"signed version {p['version']} with the contents of version {was}: {args.out}", file=sys.stderr)
            return 0 if args.no_install else _install(d, args.out if args.out != "-" else "", text)
        if c == "leave":
            why = _person("policy leave")
            if why:
                return _fail("policy leave", why)
            if not d.used():
                return _fail("policy leave", "this machine is not enrolled")
            if not _confirm(f"Stop enforcing the team policy in {d.path}?"):
                return 1
            _log("policy", {"note": "left the team policy", "path": d.path, "policy": d.load().label()})
            os.rename(d.path, d.path + datetime.now(timezone.utc).strftime(".left-%Y%m%dT%H%M%SZ"))
            print("left; the files were kept next to the old directory")
            return 0
        pol = d.load()
        if args.json:
            print(json.dumps({"state": pol.state, "org": pol.org, "version": pol.version, "expires": pol.expires, "signed_by": pol.keys, "source": pol.source,
                              "locked": pol.locked, "history": d.history(), "warnings": pol.warnings, "policy": pol.body}, indent=2))
        else:
            print(f"policy: {pol.label()}" + (f" ({pol.state})" if pol.state not in ("none", "lockdown") else ""))
            if pol.enrolled:
                print(f"from: {pol.source}\nsigned by: {', '.join(pol.keys) or 'nothing valid'}\nexpires: {pol.expires or 'never'}\nlocal settings may "
                      + ("only tighten it" if pol.locked else "relax it") + f"\nversions seen here: {', '.join(map(str, d.history())) or 'none'}")
                for k, v in sorted(pol.body.get("mandatory", {}).items()):
                    print(f"mandatory: {k} = {v}")
            for w in pol.warnings:
                print(f"warning: {w}")
        return 1 if pol.state == "lockdown" else 0
    except (policy.PolicyError, signing.BadKey, tomllib.TOMLDecodeError) as exc:
        return _fail(f"policy {c}", exc)
    except PermissionError as exc:
        return _fail(f"policy {c}", f"{exc}; the system policy needs administrator rights")
    except OSError as exc:
        return _fail(f"policy {c}", exc)


def _install(d: policy.PolicyDir, source: str, text: str = "") -> int:
    p, changed = d.install(text or policy.fetch(source))
    print(f"{p['org']} version {p['version']} " + ("installed" if changed else "is already installed"))
    if changed:
        _log("policy", {"note": f"installed {p['org']} version {p['version']}", "path": d.path, "policy": f"{p['org']}:v{p['version']}"})
    for n in _unknown_names(p["policy"]):
        print(f"warning: this version of Kneepad has no {n}; upgrade it", file=sys.stderr)
    return 0


# --------------------------------------------------------------------- approvals
def _show_request(r: dict) -> None:
    s = r["shown"]
    print(f"request {r['id']}\n")
    for line in str(s.get("action", "")).splitlines() or [""]:
        print("    " + printable(line))
    print()
    for label, key in (("agent", "agent"), ("tool", "tool"), ("where", "where"), ("machine", "device"), ("user", "user"), ("policy", "policy"),
                       ("if it is a mistake", "impact")):
        if s.get(key):
            print(f"{label}: {printable(str(s[key]))}")
    if s.get("production"):
        print("PRODUCTION: " + printable("; ".join(s["production"])))
    print("rules: " + ", ".join(s.get("rules", [])))


def cmd_approve(args) -> int:
    store = ApprovalStore(kneepad_home(), load_config(os.getcwd()))
    a = store.cfg.approvals
    try:
        if args.request:
            with open(args.request, encoding="utf-8") as fh:
                r = json.load(fh)
            if not isinstance(r, dict) or not {"id", "fingerprint", "shown"} <= set(r) or not str(r["fingerprint"]).startswith(str(r["id"])):
                return _fail("approve", f"{args.request} is not a request (kneepad approvals show ID --json)")
            if args.id and args.id != r["id"]:
                return _fail("approve", f"that file is request {r['id']}, not {args.id}")
            if not args.key:
                return _fail("approve", "a request from another machine needs --key")
        elif args.id:
            r = store.get_request(args.id)
        else:
            return _fail("approve", "give the id that was printed when the action was stopped (kneepad approvals list)", 2)
        why = _person("approve")
        if why:
            return _fail("approve", why)
        _show_request(r)
        who = args.name or identity.user()
        if not _confirm(f"\nAllow exactly this, {args.uses} time{'s' if args.uses != 1 else ''}, for the next {args.minutes:g} minutes, as {who}?"):
            _log("approval", {"note": "refused", "request": r["id"], "approver": who})
            print("not approved")
            return 1
        if args.key:
            token = make_token(r, signing.load_private(args.key), who, args.reason, args.minutes, args.uses)
            if args.request:
                print(token)
                print("Give this to the machine that asked: kneepad approvals add TOKEN, or KNEEPAD_APPROVAL=TOKEN in its environment.", file=sys.stderr)
                return 0
            g = store.store_signed(token)
        else:
            g = store.approve(r["id"], who, args.reason, args.minutes, args.uses)
    except (ApprovalError, signing.BadKey, ValueError, OSError) as exc:
        return _fail("approve", exc)
    _log("approval", {"note": "approved", "request": g["id"], "approver": g["approver"], "reason": g["reason"], "method": g["method"], "expires": g["expires"], "uses": g["uses"]})
    print(f"approved until {datetime.fromtimestamp(g['expires']).strftime('%H:%M:%S')}. Tell the agent to run exactly the same thing again.")
    if not a["require_signed"] and not args.reason:
        print("tip: --reason TEXT is kept in the audit log")
    return 0


def cmd_approvals(args) -> int:
    store = ApprovalStore(kneepad_home(), load_config(os.getcwd()))
    try:
        if args.approvals_cmd == "list":
            rows = store.pending()
            if args.json:
                print(json.dumps(rows, indent=2))
                return 0
            for r in rows:
                print(f"{r['id']}  {datetime.fromtimestamp(r['created']).strftime('%m-%d %H:%M')}  {r['shown'].get('agent', ''):<12} {printable(str(r['shown'].get('action', '')))[:110]}")
            if not rows:
                print("no open requests")
            return 0
        if args.approvals_cmd == "show":
            r = store.get_request(args.id)
            if args.json:
                print(json.dumps(r, indent=2))
            else:
                _show_request(r)
            return 0
        g = store.store_signed(args.token)
        _log("approval", {"note": "added", "request": g["id"], "approver": g["approver"], "reason": g["reason"], "method": "signed", "expires": g["expires"], "uses": g["uses"]})
        print(f"added: {g['approver']} allows request {g['id']}")
        return 0
    except ApprovalError as exc:
        return _fail("approvals", exc)


def cmd_break_glass(args) -> int:
    home = kneepad_home()
    store = ApprovalStore(home, load_config(os.getcwd()))
    if args.end:
        ended = store.end_break_glass()
        if ended:
            _log("break-glass", {"note": "ended"})
        print("break-glass ended" if ended else "break-glass was not on")
        return 0
    why = _person("break-glass")
    if why:
        return _fail("break-glass", why)
    scope = os.path.realpath(identity.repo(os.getcwd()).get("root") or os.getcwd())
    if scope in (os.path.realpath(os.path.expanduser("~")), os.path.abspath(os.sep)):
        return _fail("break-glass", f"start it inside a project, not in {scope}")
    try:
        print(f"For {args.minutes:g} minutes, in {scope}, everything Kneepad would ask about or could be configured to allow goes ahead.\n"
              "Rules that cannot be overridden still apply, safety copies are still made, and every action is recorded with your reason.")
        if not _confirm("Continue?"):
            return 1
        g = store.break_glass(scope, identity.user(), identity.device(store.log.ensure_key()), args.reason, args.minutes)
    except (ApprovalError, OSError) as exc:
        return _fail("break-glass", exc)
    _log("break-glass", {"note": "started", "id": g["id"], "scope": scope, "reason": g["reason"], "expires": g["expires"]})
    print(f"on until {datetime.fromtimestamp(g['expires']).strftime('%H:%M:%S')}. To stop early: kneepad break-glass --end")
    return 0


# ----------------------------------------------------------------------- gateway
def cmd_mcp(args) -> int:
    from . import gateway
    if args.mcp_cmd == "run":
        argv = args.argv[1:] if args.argv[:1] == ["--"] else args.argv
        if not argv:
            return _fail("mcp run", "usage: kneepad mcp run --name NAME -- SERVER [ARGS...]", 2)
        return gateway.serve(args.name, argv)
    try:
        for m in gateway.rewrite(args.file, args.mcp_cmd == "wrap", args.server or []):
            print(m)
    except (OSError, ValueError) as exc:
        return _fail(f"mcp {args.mcp_cmd}", exc)
    if args.mcp_cmd == "wrap":
        print("Restart the client. If the same agent also runs a Kneepad hook that sees MCP calls, use one or the other: both would ask, and one approval covers one check.")
    return 0


# ------------------------------------------------------------------------- audit
def _query(args) -> Any:
    from .auditops import Query, when
    return Query(since=when(args.since) if args.since else "", until=when(args.until) if args.until else "", action=args.action or "", rule=args.rule or "",
                 session=args.session or "", repo=args.repo or "", user=args.user or "", agent=args.agent or "", text=args.text or "")


def cmd_audit(args) -> int:
    from . import auditops
    log = AuditLog()
    cfg = load_config(os.getcwd())
    try:
        if args.audit_cmd == "export":
            man = auditops.export(log, args.out, _query(args), args.format, signing.load_private(args.sign_key) if args.sign_key else None)
            print(f"wrote {man['entries']} entries to {args.out} and {args.out}.manifest.json" + (", signed" if "signature" in man else ""))
            return 0
        if args.audit_cmd == "verify-export":
            problems, notes = auditops.verify_export(args.file, signing.load_public(args.key) if args.key else None)
            for p in problems:
                print(f"PROBLEM: {p}")
            for n in notes:
                print(f"note: {n}")
            print("FAILED" if problems else "OK")
            return 1 if problems else 0
        if args.audit_cmd == "prune":
            keep = int(cfg.audit["retention_days"])  # type: ignore[call-overload]
            if args.older_than_days < keep:
                return _fail("audit prune", f"your settings keep entries for {keep} days")
            n = log.prune(auditops.when(f"{args.older_than_days:g}d"), args.archive or "")
            if n:
                _log("retention", {"note": f"pruned {n} entries older than {args.older_than_days:g} days", "archive": args.archive or ""})
            print(f"removed {n} entries" + (f", kept in {args.archive}" if n and args.archive else ""))
            return 0
        url = args.url or str(cfg.audit["webhook"])
        if not url:
            return _fail("audit ship", "give --url, or set [audit] webhook in your config")
        sent, err = auditops.ship(log, url, args.format)
        print(f"sent {sent} entries")
        return _fail("audit ship", f"stopped: {err}. The rest will be sent next time") if err else 0
    except (ValueError, OSError) as exc:
        return _fail(f"audit {args.audit_cmd}", exc)


def cmd_incident(args) -> int:
    from . import auditops
    log = AuditLog()
    try:
        q = _query(args)
        rows = [e for e in log.read_all() if q.match(e)]
        if args.incident_cmd == "search":
            rows = rows[-args.limit:]
            if args.json:
                print(json.dumps(rows, indent=2))
                return 0
            for e in rows:
                d = e.get("data") if isinstance(e.get("data"), dict) else {}
                rules = ",".join(str(f.get("rule")) for f in d.get("findings", []) if isinstance(f, dict))
                print(f"{e.get('seq'):>5} {e.get('ts')} {str(d.get('outcome') or d.get('action') or e.get('event')):<6} {str(d.get('integration') or d.get('tool') or ''):<12} "
                      f"{rules} {printable(auditops.subject_of(d))}"[:220])
            if not rows:
                print("nothing matches")
            return 0
        title = "Incident report"
        if args.around:
            hit = next((e for e in log.read_all() if e.get("seq") == args.around), None)
            if hit is None:
                return _fail("incident report", f"no entry {args.around}")
            t = datetime.fromisoformat(hit["ts"].replace("Z", "+00:00")).timestamp()
            rows = [e for e in rows if abs(datetime.fromisoformat(e["ts"].replace("Z", "+00:00")).timestamp() - t) <= args.minutes * 60]
            title += f": {args.minutes:g} minutes around entry {args.around}"
        elif not q.given():
            return _fail("incident report", "say which entries: --session, --around SEQ, --since or another filter", 2)
        _write_or_print(args.out, auditops.timeline(log, rows, title))
        return 0
    except ValueError as exc:
        return _fail(f"incident {args.incident_cmd}", exc)


def cmd_rollback(args) -> int:
    from . import auditops
    log = AuditLog()
    rows = auditops.undoable(log)
    if args.list:
        for u in rows[:50]:
            print(f"{u.seq:>5} {u.ts} {printable(u.subject)[:120]}")
        if not rows:
            print("nothing to roll back")
        return 0
    if args.seq:
        rows = [u for u in rows if u.seq == args.seq]
    if not rows:
        return _fail("rollback", f"entry {args.seq} has no safety copy left" if args.seq else "nothing to roll back: no recorded action has a safety copy left")
    u = rows[0]
    print(f"rolling back entry {u.seq}, {u.ts}: {printable(u.subject)[:200]}")
    if args.dry_run:
        for s in u.snapshots:
            print(f"would restore safety copy {s}")
        return 0
    try:
        msgs = auditops.roll_back(log, u)
    except OSError as exc:
        return _fail("rollback", exc)
    for m in msgs:
        print(m)
    return 1 if any(m.startswith("could not") for m in msgs) else 0


# --------------------------------------------------------- packs, bench, evidence
def cmd_pack(args) -> int:
    from .rules import available_packs, load_rules_text, read_pack
    try:
        if args.pack_cmd == "list":
            on = set(load_config(os.getcwd()).packs)
            for n in available_packs():
                p = read_pack(n)
                print(f"{'on ' if n in on else 'off'} {n:<11} {len(p['rule'])} rules  {p['pack']['about']}")
            print('\nTo turn packs on: packs = ["aws", "terraform"] in ~/.kneepad/config.toml, .kneepad.toml or a team policy.')
            return 0
        p = read_pack(args.name)
        print(f"{p['pack']['title']}: {p['pack']['about']}\n")
        for r in p["rule"]:
            print(f"{r['id']:<30} {r['severity']:<7} {r['action']:<5} {r['title']}\n    for example: {r['examples']['match'][0]}")
        return 0
    except ValueError as exc:
        return _fail("pack", exc)


def cmd_bench(args) -> int:
    from . import bench
    try:
        results = bench.run(bench.load_cases(args.cases or ""), args.hook or "")
    except (ValueError, OSError) as exc:
        return _fail("bench", exc, 2)
    if args.json:
        print(json.dumps({**bench.summary(results), "results": [{"id": r.case["id"], "got": r.action, "expected": r.case["expect"], "pass": r.ok, "rules": r.rules} for r in results]}, indent=2))
    elif args.markdown:
        print(bench.markdown(results, args.hook or ""), end="")
    else:
        print(bench.text(results), end="")
    return 1 if bench.unexpected(results) and not args.hook else 0


def cmd_evidence(args) -> int:
    from . import evidence
    names = list(evidence.FRAMEWORKS) if "all" in args.framework else list(dict.fromkeys(args.framework))
    try:
        files = evidence.build(kneepad_home(), os.getcwd(), args.out, names, args.since, signing.load_private(args.sign_key) if args.sign_key else None)
    except FileExistsError:
        return _fail("evidence", f"{args.out} already exists; choose a new directory")
    except (ValueError, OSError) as exc:
        return _fail("evidence", exc)
    print(f"wrote {len(files)} files to {args.out}\n{evidence.DISCLAIMER}")
    return 0


# ------------------------------------------------------------------------ parser
def _filters(s: argparse.ArgumentParser) -> None:
    s.add_argument("--since", help="30m, 12h, 7d or a date")
    s.add_argument("--until", help="30m, 12h, 7d or a date")
    s.add_argument("--action", choices=["allow", "ask", "deny"])
    s.add_argument("--rule", help="part of a rule id")
    s.add_argument("--session", help="start of a session id")
    s.add_argument("--repo", help="part of a repository URL or directory")
    s.add_argument("--user")
    s.add_argument("--agent", help="claude, codex, cursor, ...")
    s.add_argument("--text", help="any text in the entry")


def register(sub: Any) -> None:
    s = sub.add_parser("policy", help="sign, install and inspect a team policy")
    ps = s.add_subparsers(dest="policy_cmd", required=True)
    s.set_defaults(func=cmd_policy)
    x = ps.add_parser("status", help="which policy is in force here")
    x.add_argument("--json", action="store_true")
    x = ps.add_parser("template", help="write a starting policy.toml")
    x.add_argument("-o", "--out", default="-")
    x = ps.add_parser("keygen", help="make a signing key pair")
    x.add_argument("path")
    x = ps.add_parser("sign", help="turn policy.toml into a signed bundle")
    x.add_argument("file")
    x.add_argument("--key", action="append", required=True, help="private key file (repeat for several signers)")
    x.add_argument("-o", "--out", default="policy.json")
    x = ps.add_parser("verify", help="check a bundle without installing it")
    x.add_argument("file")
    x.add_argument("--org", required=True)
    x.add_argument("--key", action="append", required=True, help="public key or .pub file")
    x.add_argument("--threshold", type=int, default=1)
    x = ps.add_parser("enroll", help="trust a team's public key on this machine")
    x.add_argument("--org", required=True)
    x.add_argument("--key", action="append", required=True, help="public key or .pub file")
    x.add_argument("--threshold", type=int, default=1, help="how many of the keys must sign")
    x.add_argument("--url", help="https address the bundle is published at")
    x.add_argument("--system", action="store_true", help="for every user of this machine (needs administrator rights)")
    x.add_argument("--yes", action="store_true", help="for provisioning scripts")
    x = ps.add_parser("install", help="verify and activate a bundle from a file or https URL")
    x.add_argument("file")
    x.add_argument("--system", action="store_true")
    x = ps.add_parser("pull", help="fetch the newest bundle from the enrolment URL (run it from cron)")
    x.add_argument("--system", action="store_true")
    x = ps.add_parser("rollback", help="sign an earlier version's contents as a new version, and install it")
    x.add_argument("--to", type=int, required=True, help="the version to go back to")
    x.add_argument("--key", action="append", required=True)
    x.add_argument("--reason", default="")
    x.add_argument("--expires-days", type=float, default=0)
    x.add_argument("-o", "--out", default="policy.json")
    x.add_argument("--no-install", action="store_true")
    x.add_argument("--system", action="store_true")
    ps.add_parser("leave", help="stop enforcing the team policy on this machine")

    s = sub.add_parser("approve", help="allow one exact action that Kneepad stopped")
    s.add_argument("id", nargs="?")
    s.add_argument("--reason", default="", help="kept in the audit log")
    s.add_argument("--minutes", type=float, default=15)
    s.add_argument("--uses", type=int, default=1)
    s.add_argument("--name", help="your name as an approver (default: your user name)")
    s.add_argument("--key", help="sign with this private key")
    s.add_argument("--request", help="a request from another machine, as saved by kneepad approvals show ID --json")
    s.set_defaults(func=cmd_approve)

    s = sub.add_parser("approvals", help="open approval requests, and adding a signed approval")
    q = s.add_subparsers(dest="approvals_cmd", required=True)
    s.set_defaults(func=cmd_approvals)
    x = q.add_parser("list", help="requests waiting for a person")
    x.add_argument("--json", action="store_true")
    x = q.add_parser("show", help="everything about one request")
    x.add_argument("id")
    x.add_argument("--json", action="store_true")
    x = q.add_parser("add", help="add an approval signed on another machine")
    x.add_argument("token")

    s = sub.add_parser("break-glass", help="let overridable rules through for a few minutes, on the record")
    s.add_argument("--reason", default="")
    s.add_argument("--minutes", type=float, default=15)
    s.add_argument("--end", action="store_true")
    s.set_defaults(func=cmd_break_glass)

    s = sub.add_parser("mcp", help="check every tool call to an MCP server, with any client")
    q = s.add_subparsers(dest="mcp_cmd", required=True)
    s.set_defaults(func=cmd_mcp)
    x = q.add_parser("run", help="start a server behind the gateway")
    x.add_argument("--name", required=True, help="the server's name in your rules: mcp__NAME__tool")
    x.add_argument("argv", nargs=argparse.REMAINDER)
    for n, h in (("wrap", "put the gateway in front of the servers in a client's JSON config"), ("unwrap", "take it out again")):
        x = q.add_parser(n, help=h)
        x.add_argument("file")
        x.add_argument("--server", action="append", help="only this server (repeatable)")

    s = sub.add_parser("audit", help="export, check, prune or ship the audit log")
    q = s.add_subparsers(dest="audit_cmd", required=True)
    s.set_defaults(func=cmd_audit)
    x = q.add_parser("export", help="write entries and a manifest that can be checked elsewhere")
    x.add_argument("-o", "--out", required=True)
    x.add_argument("--format", choices=["jsonl", "csv"], default="jsonl")
    x.add_argument("--sign-key", help="sign the manifest with this private key")
    _filters(x)
    x = q.add_parser("verify-export", help="check an export; needs only its two files")
    x.add_argument("file")
    x.add_argument("--key", help="the signer's public key or .pub file")
    x = q.add_parser("prune", help="remove old entries and keep the rest verifiable")
    x.add_argument("--older-than-days", type=float, required=True)
    x.add_argument("--archive", help="append what is removed to this file")
    x = q.add_parser("ship", help="send new entries to a log collector (run it from cron)")
    x.add_argument("--url")
    x.add_argument("--format", choices=["ndjson", "splunk"], default="ndjson")

    s = sub.add_parser("incident", help="find entries, and reconstruct what happened")
    q = s.add_subparsers(dest="incident_cmd", required=True)
    s.set_defaults(func=cmd_incident)
    x = q.add_parser("search", help="list matching entries")
    x.add_argument("--limit", type=int, default=50)
    x.add_argument("--json", action="store_true")
    _filters(x)
    x = q.add_parser("report", help="write out what was tried, decided and copied, in order")
    x.add_argument("--around", type=int, help="an entry's sequence number")
    x.add_argument("--minutes", type=float, default=30)
    x.add_argument("-o", "--out", default="-")
    _filters(x)

    s = sub.add_parser("rollback", help="undo the last action that has a safety copy")
    s.add_argument("--seq", type=int, help="undo this audit entry instead")
    s.add_argument("--list", action="store_true", help="show what can be undone")
    s.add_argument("--dry-run", action="store_true")
    s.set_defaults(func=cmd_rollback)

    s = sub.add_parser("pack", help="policy packs for cloud providers, databases and platforms")
    q = s.add_subparsers(dest="pack_cmd", required=True)
    s.set_defaults(func=cmd_pack)
    q.add_parser("list", help="which packs there are, and which are on")
    x = q.add_parser("show", help="the rules in one pack")
    x.add_argument("name")

    s = sub.add_parser("bench", help="score Kneepad, or another hook, on incidents, bypasses and everyday commands")
    s.add_argument("--hook", help="command of another Claude Code style hook to score instead")
    s.add_argument("--cases", help="your own cases file")
    g = s.add_mutually_exclusive_group()
    g.add_argument("--json", action="store_true")
    g.add_argument("--markdown", action="store_true")
    s.set_defaults(func=cmd_bench)

    s = sub.add_parser("evidence", help="evidence for SOC 2, ISO 27001 or NIST AI RMF reviews (not a certification)")
    s.add_argument("--framework", action="append", choices=["soc2", "iso27001", "nist-ai-rmf", "all"], required=True)
    s.add_argument("--since", default="90d")
    s.add_argument("-o", "--out", required=True, help="a new directory")
    s.add_argument("--sign-key", help="sign the log export with this private key")
    s.set_defaults(func=cmd_evidence)
