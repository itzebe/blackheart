"""Match the manipulation catalog to a contract surface.

A primitive is a LEAD only when a *distinctive* signal and its context (when the
primitive defines one) both appear, and no defeat signal is present. A generic
word ("transfer", "owner") alone produces UNTESTABLE, never a lead. This is the
same precision rule the dedupe layer uses: a generic word must never carry
match weight.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from typing import Iterable, Optional

from ..ingest.solidity import ContractSurface
from ..mindset import ATTACKER_QUESTION
from .catalog import CATALOG, ManipulationPrimitive

LEAD = "LEAD"
UNTESTABLE = "UNTESTABLE"


@dataclass(frozen=True)
class Candidate:
    primitive: ManipulationPrimitive
    score: float
    evidence: tuple[str, ...]
    reasons: tuple[str, ...]
    status: str = LEAD
    #: The protocol function(s) that read the oracle price. A manipulable oracle
    #: is a lead only when something consumes it; ``UNRESOLVED`` says the tree
    #: does not show the consumer, not that none exists.
    consumer: tuple[str, ...] = ()
    consumer_status: str = "UNRESOLVED"

    def to_dict(self) -> dict:
        return {
            "id": self.primitive.id,
            "name": self.primitive.name,
            "family": self.primitive.family,
            "status": self.status,
            "score": self.score,
            "consumer": list(self.consumer),
            "consumer_status": self.consumer_status,
            "mechanism": self.primitive.mechanism,
            "impact": self.primitive.impact,
            "outcome": self.primitive.outcome,
            "levers": list(self.primitive.levers),
            "preconditions": list(self.primitive.preconditions),
            "probe": self.primitive.probe,
            "evidence": list(self.evidence),
            "reasons": list(self.reasons),
            "limitations": self.primitive.limitations,
            "references": list(self.primitive.references),
        }


@dataclass(frozen=True)
class ManipulationReport:
    target: str
    candidates: tuple[Candidate, ...]
    question: str = ATTACKER_QUESTION

    @property
    def leads(self) -> tuple[Candidate, ...]:
        return tuple(c for c in self.candidates if c.status == LEAD)

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "question": self.question,
            "leads": [c.to_dict() for c in self.leads],
            "untestable": [c.to_dict() for c in self.candidates
                           if c.status == UNTESTABLE],
        }


def _chunks(contract: ContractSurface) -> list[tuple[str, str, int]]:
    """(lowercased haystack, label, line) for each function and the state."""
    chunks: list[tuple[str, str, int]] = []
    for func in contract.functions:
        hay = "\n".join([func.name, " ".join(func.modifiers), func.body]).lower()
        chunks.append((hay, f"{contract.name}.{func.name}", func.line))
    state = " ".join([
        *contract.state_vars,
        *contract.modifiers_defined,
        *[t for _, t in contract.state_types],
        *contract.bases,
    ]).lower()
    chunks.append((state, f"{contract.name}.<state>", contract.line))
    return chunks


def _labels(signal: str, chunks: Iterable[tuple[str, str, int]]) -> list[str]:
    return [f"{label}:{line}" for hay, label, line in chunks if signal in hay]


def _match(primitive: ManipulationPrimitive,
           chunks: list[tuple[str, str, int]]) -> Optional[Candidate]:
    if any(_labels(s, chunks) for s in primitive.absent_any):
        return None
    req = [s for s in primitive.required_any if _labels(s, chunks)]
    ctx = [s for s in primitive.context_any if _labels(s, chunks)]
    other = [s for s in primitive.signals
             if s not in primitive.required_any and s not in primitive.context_any
             and _labels(s, chunks)]
    if not (req or ctx or other):
        return None

    evidence: list[str] = []
    reasons: list[str] = []
    for signal in req:
        for label in _labels(signal, chunks):
            evidence.append(label)
            reasons.append(f"distinctive signal {signal!r} in {label}")
    for signal in ctx:
        for label in _labels(signal, chunks):
            evidence.append(label)
            reasons.append(f"context signal {signal!r} in {label}")
    for signal in other:
        for label in _labels(signal, chunks):
            reasons.append(f"supporting signal {signal!r} in {label}")

    complete = bool(req) and (not primitive.context_any or bool(ctx))
    if complete:
        score = min(1.0, 0.45 + 0.15 * len(req) + 0.10 * len(ctx)
                    + 0.05 * len(other))
        status = LEAD
    else:
        score = 0.25
        status = UNTESTABLE
    return Candidate(
        primitive=primitive,
        score=round(score, 3),
        evidence=tuple(dict.fromkeys(evidence)),
        reasons=tuple(dict.fromkeys(reasons))[:10],
        status=status,
    )


_ORACLE_READ_METHODS = (
    "getPrices", "getPrice", "latestAnswer", "latestRoundData", "peek",
)


def resolve_oracle_consumers(contracts: Iterable[ContractSurface]) -> tuple[str, ...]:
    """Find the functions that read an oracle price, across every contract.

    This is the link a single-contract match lacks: a manipulable oracle is only
    a finding when a protocol contract consumes its price. The consumer is a
    resolved lead, not a priced manipulation.
    """
    out: list[str] = []
    for contract in contracts:
        for func in contract.functions:
            for method in _ORACLE_READ_METHODS:
                if func.name == method:
                    continue
                if re.search(rf"\.\s*{method}\s*\(", func.body):
                    out.append(f"{contract.name}.{func.name}:{func.line}")
                    break
    return tuple(dict.fromkeys(out))


def match_contract(contract: ContractSurface, catalog=CATALOG,
                   surfaces: Iterable[ContractSurface] = ()) -> ManipulationReport:
    """Match one contract's surface against the catalog (leads only)."""
    chunks = _chunks(contract)
    candidates = [c for p in catalog if (c := _match(p, chunks)) is not None]
    surfaces = tuple(surfaces)
    if surfaces:
        consumers = resolve_oracle_consumers(surfaces)
        candidates = [
            replace(c, consumer=consumers,
                    consumer_status="RESOLVED" if consumers else "UNRESOLVED")
            if c.primitive.id == "oracle-manipulation" else c
            for c in candidates
        ]
    candidates.sort(key=lambda c: (-c.score, c.primitive.id))
    return ManipulationReport(target=contract.name, candidates=tuple(candidates))


def match_contracts(contracts: Iterable[ContractSurface],
                    catalog=CATALOG) -> tuple[ManipulationReport, ...]:
    contracts = tuple(contracts)
    return tuple(match_contract(c, catalog, surfaces=contracts) for c in contracts)
