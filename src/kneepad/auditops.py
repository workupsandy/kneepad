"""Working with the audit log after the fact: search, reconstruct, export, verify an export, send to a log collector, roll back."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from . import identity, notify, signing
from .audit import AuditLog, canonical, entry_hash
from .snapshots import SnapshotError, SnapshotStore

EXPORT_DOMAIN = "kneepad-export-v1"
_TS = "%Y-%m-%dT%H:%M:%S.%fZ"


def when(text: str) -> str:
    """`7d`, `12h`, `30m` or a date as the log's own timestamp format, so times compare as text."""
    m = re.fullmatch(r"(\d+(?:\.\d+)?)([mhdw])", text.strip())
    if m:
        try:
            t = datetime.now(timezone.utc) - timedelta(minutes=float(m.group(1)) * {"m": 1, "h": 60, "d": 1440, "w": 10080}[m.group(2)])
        except OverflowError:
            raise ValueError(f"{text!r} is too far back") from None
        return t.strftime(_TS)
    try:
        t = datetime.fromisoformat(text.strip().replace("Z", "+00:00"))
    except ValueError:
        raise ValueError(f"{text!r} is not a time; use 30m, 12h, 7d or 2026-12-31") from None
    return (t if t.tzinfo else t.replace(tzinfo=timezone.utc)).astimezone(timezone.utc).strftime(_TS)


@dataclass
class Query:
    since: str = ""
    until: str = ""
    action: str = ""
    rule: str = ""
    session: str = ""
    repo: str = ""
    user: str = ""
    agent: str = ""
    text: str = ""

    def given(self) -> Dict[str, str]:
        return {k: v for k, v in self.__dict__.items() if v}

    def match(self, e: Dict[str, Any]) -> bool:
        d = e.get("data") if isinstance(e.get("data"), dict) else {}
        found = d.get("findings") if isinstance(d.get("findings"), list) else []
        ts = str(e.get("ts", ""))
        return (not self.since or ts >= self.since) and (not self.until or ts <= self.until) \
            and (not self.action or self.action in (d.get("action"), d.get("outcome"))) \
            and (not self.rule or any(isinstance(f, dict) and self.rule in str(f.get("rule")) for f in found)) \
            and (not self.session or str(d.get("session", "")).startswith(self.session)) \
            and (not self.repo or self.repo.lower() in f"{d.get('repo', '')} {d.get('cwd', '')}".lower()) \
            and (not self.user or self.user == d.get("user")) and (not self.agent or self.agent in (d.get("integration"), d.get("tool"))) \
            and (not self.text or self.text.lower() in json.dumps(d, ensure_ascii=False).lower())


def subject_of(d: Dict[str, Any]) -> str:
    return str(d.get("command") or d.get("path") or d.get("arguments") or d.get("message") or d.get("note") or "")


# ---------------------------------------------------------------- reconstruction
def timeline(log: AuditLog, entries: List[Dict[str, Any]], title: str) -> str:
    """Markdown account of what an agent tried, what was decided and by whom, and what can still be undone."""
    res = log.verify()
    store = SnapshotStore(log.home)
    head = entries[0].get("data", {}) if entries else {}
    lines = [f"# {title}", "", f"- Entries: {len(entries)}" + (f", {entries[0]['ts']} to {entries[-1]['ts']}" if entries else ""),
             f"- Log integrity: {'verified, ' + str(res.count) + ' entries' if res.ok else 'FAILED, ' + res.error}",
             f"- User: {head.get('user', 'not recorded')}; device: {head.get('device', 'not recorded')}; repository: {head.get('repo', 'not recorded')}", "",
             "Only actions Kneepad had an opinion on are here, unless audit.log_all is on. Calls the hook never saw are found by `kneepad coverage`.", ""]
    undo: List[str] = []
    for e in entries:
        d = e.get("data") if isinstance(e.get("data"), dict) else {}
        what = subject_of(d).replace("```", "'''")
        verdict = d.get("outcome") or d.get("action") or ""
        lines += [f"## {e.get('seq')}. {e.get('ts')} {e.get('event')} {verdict}".rstrip(), ""]
        if what:
            lines += ["```", what[:3000], "```", ""]
        if d.get("normalized"):
            lines.append("- Runs: " + "; ".join(f"`{c}`" for c in d["normalized"][:10]))
        for f in d.get("findings", []) if isinstance(d.get("findings"), list) else []:
            lines.append(f"- {f.get('rule')} ({f.get('severity')}, {f.get('action')}): {f.get('detail', '')}")
        for label, key in (("Agent", "integration"), ("Model", "model"), ("Session", "session"), ("Directory", "cwd"), ("Policy", "policy"),
                           ("If it was a mistake", "impact")):
            if d.get(key):
                lines.append(f"- {label}: {d[key]}")
        if d.get("production"):
            lines.append("- Production: " + "; ".join(d["production"]))
        a = d.get("approval")
        if isinstance(a, dict):
            lines.append(f"- Allowed by {a.get('approver')} ({a.get('method')} {a.get('id')}): {a.get('reason') or 'no reason given'}")
        for sid in d.get("snapshots", []) if isinstance(d.get("snapshots"), list) else []:
            here = store.get(sid) is not None
            lines.append(f"- Safety copy {sid}: {'available' if here else 'no longer on this machine'}")
            if here and d.get("outcome", d.get("action")) == "allow":
                undo.append(f"kneepad rollback --seq {e.get('seq')}")
        lines.append("")
    if undo:
        lines += ["## What can be undone", ""] + [f"    {u}" for u in dict.fromkeys(undo)] + [""]
    return "\n".join(lines)


# ------------------------------------------------------------------------ export
def export(log: AuditLog, path: str, q: Query, fmt: str = "jsonl", seed: Optional[bytes] = None) -> Dict[str, Any]:
    """Write matching entries to ``path`` and a manifest next to it. Refuses to export a log that does not verify."""
    res = log.verify()
    if not res.ok:
        raise ValueError(f"the log does not verify, so it was not exported: {res.error}")
    rows = [e for e in log.read_all() if q.match(e)]
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf, lineterminator="\n")
        w.writerow(["seq", "ts", "event", "action", "outcome", "agent", "user", "device", "repo", "session", "rules", "impact", "approver", "subject", "hash"])
        for e in rows:
            d = e["data"]
            cells = [e["seq"], e["ts"], e["event"], d.get("action", ""), d.get("outcome", ""), d.get("integration") or d.get("tool", ""), d.get("user", ""), d.get("device", ""),
                     d.get("repo", ""), d.get("session", ""), " ".join(f["rule"] for f in d.get("findings", [])), d.get("impact", ""),
                     (d.get("approval") or {}).get("approver", ""), subject_of(d), e["hash"]]
            w.writerow(["'" + c if isinstance(c, str) and c[:1] in "=+-@\t\r" and c else c for c in cells])  # a spreadsheet must not run a logged command
        body = buf.getvalue().encode("utf-8")
    else:
        body = "".join(canonical(e) + "\n" for e in rows).encode("ascii")
    seqs = [e["seq"] for e in rows]
    man: Dict[str, Any] = {
        "kneepad_export": 1, "created": datetime.now(timezone.utc).strftime(_TS), "format": fmt, "entries": len(rows), "filter": q.given(),
        "first_seq": seqs[0] if seqs else 0, "last_seq": seqs[-1] if seqs else 0, "contiguous": seqs == list(range(seqs[0], seqs[0] + len(seqs))) if seqs else True,
        "log_head_seq": res.head_seq, "log_head_hash": res.head_hash, "sha256": hashlib.sha256(body).hexdigest(),
        "user": identity.user(), "device": identity.device(log.ensure_key()),
    }
    if seed is not None:
        man["public_key"] = signing.PUBLIC_PREFIX + signing.ed25519.public_key(seed).hex()
        man["signature"] = signing.sign(EXPORT_DOMAIN, seed, canonical(man).encode("ascii"))
    with open(path, "wb") as fh:
        fh.write(body)
    with open(path + ".manifest.json", "w", encoding="ascii") as fh:
        json.dump(man, fh, indent=2, sort_keys=True)
        fh.write("\n")
    return man


def verify_export(path: str, public: Optional[bytes] = None) -> Tuple[List[str], List[str]]:
    """(problems, notes) for an exported file. Needs neither the log nor the machine it came from."""
    problems: List[str] = []
    notes: List[str] = []
    try:
        with open(path, "rb") as fh:
            body = fh.read()
        with open(path + ".manifest.json", encoding="ascii") as fh:
            man = json.load(fh)
        if not isinstance(man, dict) or man.get("kneepad_export") != 1:
            raise ValueError("not a Kneepad export manifest")
    except (OSError, ValueError) as exc:
        return [str(exc)], []
    if hashlib.sha256(body).hexdigest() != man.get("sha256"):
        problems.append("the file does not match the manifest's SHA-256 (it was changed after export)")
    sig = man.pop("signature", None)
    if public is not None:
        if not sig or man.get("public_key") != signing.PUBLIC_PREFIX + public.hex() or not signing.verify(EXPORT_DOMAIN, public, canonical(man).encode("ascii"), sig):
            problems.append("the manifest is not signed by the key you gave")
        else:
            notes.append(f"signed by key {signing.key_id(public)}")
    elif sig:
        notes.append("signed, but not checked: pass --key with the signer's public key, obtained separately")
    else:
        notes.append("not signed: this shows the file matches its manifest, not who made either")
    if man.get("format") == "jsonl":
        prev: Optional[Dict[str, Any]] = None
        n = 0
        for line in body.decode("ascii", errors="replace").splitlines():
            n += 1
            try:
                e = json.loads(line)
                if entry_hash({k: v for k, v in e.items() if k not in ("hash", "hmac")}) != e["hash"]:
                    problems.append(f"entry {e.get('seq')}: contents do not match its hash")
            except (ValueError, KeyError, TypeError, AttributeError):
                problems.append(f"line {n}: not an audit entry")
                break
            if man.get("contiguous") and prev is not None and (e["prev"] != prev["hash"] or e["seq"] != prev["seq"] + 1):
                problems.append(f"entry {e['seq']}: does not follow the entry before it")
            prev = e
        if n != man.get("entries"):
            problems.append(f"{n} entries, but the manifest says {man.get('entries')}")
        if not man.get("contiguous"):
            notes.append("a filtered export: each entry is checked on its own, and what the filter left out cannot be seen here")
    return problems[:20], notes


# ------------------------------------------------------------------------- SIEM
def ship(log: AuditLog, url: str, fmt: str = "ndjson", batch: int = 200) -> Tuple[int, str]:
    """Send entries the collector has not acknowledged yet. Returns (entries sent, error). Safe to run from cron."""
    state = os.path.join(log.home, "audit.ship.json")
    where = hashlib.sha256(url.encode("utf-8")).hexdigest()[:16]
    try:
        with open(state, encoding="ascii") as fh:
            seen = json.load(fh)
            done = int(seen.get(where, 0))
    except (OSError, ValueError, TypeError, AttributeError):
        seen, done = {}, 0
    rows = log.read_all()
    if rows and rows[-1].get("seq", 0) < done:
        done = 0  # the log was started again
    todo = [e for e in rows if e.get("seq", 0) > done]
    sent = 0
    for i in range(0, len(todo), batch):
        part = todo[i:i + batch]
        if fmt == "splunk":
            host = str((part[0].get("data") or {}).get("device", ""))
            body = "".join(json.dumps({"time": datetime.strptime(e["ts"], _TS).replace(tzinfo=timezone.utc).timestamp(), "source": "kneepad",
                                       "sourcetype": "_json", "host": host, "event": e}) + "\n" for e in part)
        else:
            body = "".join(canonical(e) + "\n" for e in part)
        err = notify.post(url, body.encode("utf-8"), "application/json" if fmt == "splunk" else "application/x-ndjson", notify.ship_headers(), timeout=20)
        if err:
            return sent, err
        sent += len(part)
        seen[where] = part[-1]["seq"]
        tmp = state + ".tmp"
        with open(tmp, "w", encoding="ascii") as fh:
            json.dump(seen, fh)
        os.replace(tmp, state)
    return sent, ""


# --------------------------------------------------------------------- rollback
@dataclass
class Undo:
    seq: int
    ts: str
    subject: str
    snapshots: List[str] = field(default_factory=list)


def undoable(log: AuditLog) -> List[Undo]:
    """Actions with a safety copy still on disk that have not been rolled back, newest first."""
    store = SnapshotStore(log.home)
    done = set()
    out: List[Undo] = []
    for e in reversed(log.read_all()):
        d = e.get("data") if isinstance(e.get("data"), dict) else {}
        if e.get("event") == "rollback":
            done.add(d.get("of"))
        elif e.get("event") == "decision" and d.get("snapshots") and e.get("seq") not in done:
            have = [s for s in d["snapshots"] if isinstance(s, str) and store.get(s)]
            if have:
                out.append(Undo(e["seq"], e["ts"], subject_of(d), have))
    return out


def roll_back(log: AuditLog, u: Undo) -> List[str]:
    """Put back everything one action's safety copies hold. What is there now is moved aside, never overwritten."""
    store = SnapshotStore(log.home)
    msgs: List[str] = []
    for sid in u.snapshots:
        try:
            msgs += store.restore(sid, force=True, apply=True)
        except (SnapshotError, OSError) as exc:
            msgs.append(f"could not restore {sid}: {exc}")
    log.append("rollback", {"of": u.seq, "snapshots": u.snapshots, "user": identity.user(), "result": [m[:300] for m in msgs[:20]]})
    return msgs
