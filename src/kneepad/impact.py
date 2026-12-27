"""How bad it would be if the command turned out to be a mistake: reversible, costly or irreversible."""

from __future__ import annotations

from typing import TYPE_CHECKING, List, Tuple

if TYPE_CHECKING:  # pragma: no cover
    from .engine import Finding

RANK = {"": 0, "reversible": 1, "costly": 2, "irreversible": 3}
_BY_RULE = {"yes": "reversible", "partial": "costly", "no": "irreversible"}
# Findings about how something runs or what it reads, not about what it destroys.
_NOT_ABOUT_LOSS = frozenset({"env", "analysis-limit-exceeded", "cmd-oversized", "snapshot-unavailable"})


def classify(findings: "List[Finding]") -> Tuple[str, str]:
    """(level, reason) of the worst finding. A safety copy taken first makes a local loss reversible."""
    level, why = "", ""
    for f in findings:
        if f.rule_id in _NOT_ABOUT_LOSS:
            continue
        if f.plan is not None:
            got, reason = "reversible", "Kneepad copies what it removes first (kneepad rollback)"
        else:
            got = _BY_RULE.get(f.reversible, "irreversible")
            reason = {"reversible": "it can be undone with the tool that did it",
                      "costly": "it can be rebuilt or redeployed, with downtime or work",
                      "irreversible": "nothing on this machine can bring it back"}[got]
        if RANK[got] > RANK[level]:
            level, why = got, reason
    return level, why
