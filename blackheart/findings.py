"""Finding quality gates and classification.

A candidate finding is not a vulnerability. It must pass seven gates, each of which
records evidence. Only findings that pass every gate can be classified CONFIRMED,
and only after an independent agent reproduces the result.

Severity is never inflated to raise a bounty.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from typing import Optional

# --- classifications --------------------------------------------------------
CONFIRMED = "CONFIRMED"
NEEDS_MORE_EVIDENCE = "NEEDS_MORE_EVIDENCE"
INFORMATIONAL = "INFORMATIONAL"
FALSE_POSITIVE = "FALSE_POSITIVE"
OUT_OF_SCOPE = "OUT_OF_SCOPE"
DUPLICATE_OR_KNOWN = "DUPLICATE_OR_KNOWN"
BLOCKED = "BLOCKED"

CLASSIFICATIONS = [
    CONFIRMED, NEEDS_MORE_EVIDENCE, INFORMATIONAL,
    FALSE_POSITIVE, OUT_OF_SCOPE, DUPLICATE_OR_KNOWN, BLOCKED,
]

GATES = [
    ("reachability", "Can an attacker actually reach the vulnerable operation?"),
    ("control", "Can the attacker control the required input, state, role, or sequence?"),
    ("defense_bypass", "Why do existing protections fail to prevent the attack?"),
    ("reproduction", "Can the behaviour be reproduced with a minimal PoC?"),
    ("impact", "What concrete security property is violated, and with what measurable consequence?"),
    ("independent_verification", "Can a separate agent reproduce the same result?"),
    ("scope", "Is the affected asset and vulnerability type eligible under current rules?"),
]


@dataclass
class Gate:
    key: str
    question: str
    passed: bool = False
    evidence: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Finding:
    id: str
    title: str
    asset: str
    component: str = ""
    classification: str = NEEDS_MORE_EVIDENCE
    severity: str = ""              # informational | low | medium | high | critical
    objective_id: str = ""
    chain_id: str = ""
    root_cause: str = ""
    impact: str = ""
    reproduction: list[str] = field(default_factory=list)
    poc: str = ""
    evidence_paths: list[str] = field(default_factory=list)
    gates: list[Gate] = field(default_factory=lambda: [Gate(k, q) for k, q in GATES])
    verified_by: str = ""           # independent verifier identity
    notes: str = ""

    def gate(self, key: str) -> Optional[Gate]:
        for g in self.gates:
            if g.key == key:
                return g
        return None

    def set_gate(self, key: str, passed: bool, evidence: str = "") -> None:
        g = self.gate(key)
        if g is None:
            raise KeyError(key)
        g.passed = passed
        g.evidence = evidence

    def all_gates_pass(self) -> bool:
        return all(g.passed for g in self.gates)

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Finding":
        gates = [Gate(**g) for g in d.pop("gates", [])]
        f = cls(**d)
        if gates:
            f.gates = gates
        return f


def evaluate(finding: Finding) -> Finding:
    """Classify a finding from its gates. Fail-closed: any open gate is not CONFIRMED."""
    if not finding.all_gates_pass():
        if finding.classification in (CONFIRMED,):
            # a previously confirmed finding whose evidence was withdrawn
            finding.classification = NEEDS_MORE_EVIDENCE
        return finding

    # All gates pass; a separate verifier must have reproduced it.
    if not finding.verified_by:
        finding.classification = NEEDS_MORE_EVIDENCE
        finding.notes = (finding.notes + " [gates pass but no independent verification]").strip()
        return finding

    finding.classification = CONFIRMED
    return finding


def render(finding: Finding) -> str:
    lines = [
        f"# {finding.id}: {finding.title}",
        f"asset      : {finding.asset}" + (f" / {finding.component}" if finding.component else ""),
        f"class      : {finding.classification}",
        f"severity   : {finding.severity or '(unset)'}",
        f"objective  : {finding.objective_id or '-'}  chain: {finding.chain_id or '-'}",
        "",
        "## Gates",
    ]
    for g in finding.gates:
        mark = "PASS" if g.passed else "OPEN"
        lines.append(f"  [{mark}] {g.key}: {g.question}")
        if g.evidence:
            lines.append(f"         evidence: {g.evidence}")
    lines.append("")
    lines.append(f"## Root cause\n{finding.root_cause or '(unset)'}")
    lines.append(f"\n## Impact\n{finding.impact or '(unset)'}")
    if finding.reproduction:
        lines.append("\n## Reproduction")
        for i, s in enumerate(finding.reproduction, 1):
            lines.append(f"  {i}. {s}")
    if finding.poc:
        lines.append(f"\n## PoC\n```\n{finding.poc}\n```")
    return "\n".join(lines)


def to_json(finding: Finding) -> str:
    return json.dumps(finding.to_dict(), indent=2)
