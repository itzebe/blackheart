"""Signal fusion: rank the attack context into a transparent plan.

The AI Threat Defense shape is a fusion of independent signals into a priority.
This is the local form: each entry point carries the signals it actually has --
it is an entry point, it reaches a value sink, no recognised guard stands in
front of it, the change touched it, the model cannot read it -- and the rank is
how many it carries. There is no weighted score and no threshold: the rank is
prioritisation metadata, and eligibility is the bounty gate's decision.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .context import AttackContext


@dataclass
class FusionItem:
    """One entry point, its independent signals, and the command that moves it."""

    contract: str
    function: str
    rank: int
    components: list[str] = field(default_factory=list)
    why: list[str] = field(default_factory=list)
    evidence: str = ""
    next_command: str = ""

    def to_dict(self) -> dict:
        return {
            "contract": self.contract, "function": self.function,
            "rank": self.rank, "components": list(self.components),
            "why": list(self.why), "evidence": self.evidence,
            "next_command": self.next_command,
        }


@dataclass
class Fusion:
    """A ranked plan over one attack context."""

    target: str
    items: list[FusionItem] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    #: The gate's disposition for a supplied candidate, else ``NOT_ASSESSED``.
    #: The rank never decides eligibility; the gate does.
    eligibility: str = "NOT_ASSESSED"
    gate_command: str = ""
    gate: dict | None = None

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "items": [item.to_dict() for item in self.items],
            "notes": list(self.notes),
            "eligibility": self.eligibility,
            "gate_command": self.gate_command,
            "gate": self.gate,
        }

    def render(self) -> str:
        lines = [f"# Fusion — {self.target}", ""]
        if not self.items:
            lines.append("no entry point to rank")
        for index, item in enumerate(self.items, 1):
            lines.append(
                f"{index}. {item.contract}.{item.function} "
                f"(rank {item.rank}: {', '.join(item.components)})")
            for reason in item.why:
                lines.append(f"   - {reason}")
            if item.evidence:
                lines.append(f"   - evidence: {item.evidence}")
            if item.next_command:
                lines.append(f"   - next: {item.next_command}")
        if self.gate:
            lines.append("")
            lines.append(
                f"eligibility: {self.eligibility} — "
                f"{self.gate.get('determination', '')}")
            for blocker in self.gate.get("blockers", []):
                lines.append(f"  blocker: {blocker}")
        else:
            lines.append("")
            lines.append(
                "eligibility: NOT_ASSESSED — the bounty gate decides from the "
                "program's policy; the rank is prioritisation metadata")
        if self.gate_command:
            lines.append(f"gate: {self.gate_command}")
        for note in self.notes:
            lines.append(f"note: {note}")
        return "\n".join(lines) + "\n"


def fuse(context: AttackContext, *, review: Any = None,
         candidate: Any = None) -> Fusion:
    """Rank every entry point in ``context`` by the signals it carries.

    ``review`` is optional and contributes its status to the notes; it never
    changes a rank, because a review is about the change and the rank is about
    the surface.

    ``candidate`` (a :class:`~blackheart.bounty.gate.CandidateRecord` or its
    dict) is handed to the bounty gate, and the gate's disposition is attached
    to the plan. The rank is unchanged: a rank is not eligibility, and no score
    is compared to a threshold.
    """
    eligibility = "NOT_ASSESSED"
    gate_command = ("blackheart bounty gate --record CANDIDATE.json "
                    "--policy PROGRAM.json")
    gate_result: dict | None = None
    if candidate is not None:
        from ..bounty.gate import CandidateRecord, gate

        record = (candidate if isinstance(candidate, CandidateRecord)
                  else CandidateRecord.from_dict(dict(candidate)))
        outcome = gate(record)
        eligibility = outcome.disposition
        gate_result = {
            "candidate_id": outcome.candidate_id,
            "disposition": outcome.disposition,
            "determination": outcome.determination,
            "label": outcome.label,
            "blockers": list(outcome.blockers),
            "reasons": list(outcome.reasons),
        }
    changed_files = set(context.changed_files)
    changed_functions = set(context.changed_functions)
    items: list[FusionItem] = []
    for contract in context.contracts:
        for entry in contract.entry_points:
            components = ["entry"]
            why = [f"{entry['signature']} is externally callable"]
            if entry["sinks"]:
                components.append("value-sink")
                why.append("reaches " + ", ".join(
                    sink["kind"] for sink in entry["sinks"]))
            if not entry["guards"]:
                components.append("unguarded")
                why.append("no recognised guard in front of it")
            if contract.path in changed_files or entry["name"] in changed_functions:
                components.append("changed")
                why.append("the change touched it")
            if entry["name"] in contract.unmodelled_ops:
                components.append("model-gap")
                why.append("the model cannot read it")
            rank = len(components)
            items.append(FusionItem(
                contract=contract.name, function=entry["name"], rank=rank,
                components=components, why=why,
                evidence=f"{contract.path}:{entry['line']}",
                next_command=_next_command(context, contract.name, components)))
    items.sort(key=lambda item: (-item.rank, item.contract, item.function))
    notes = [
        "rank counts independent signals; it is prioritisation metadata, not eligibility",
        "eligibility is the bounty gate's decision; no score is compared to a threshold",
    ]
    if review is not None:
        status = getattr(review, "status", None)
        if status is None and isinstance(review, dict):
            status = review.get("status")
        if status:
            notes.append(f"review status: {status}")
    return Fusion(
        target=context.source, items=items, notes=notes,
        eligibility=eligibility, gate_command=gate_command, gate=gate_result)


def _next_command(context: AttackContext, contract: str,
                  components: list[str]) -> str:
    if "value-sink" in components and "unguarded" in components:
        return (f"blackheart forge remediate {context.source} "
                f"--contract {contract}")
    if "changed" in components:
        return f"blackheart forge review {context.source} --since <ref>"
    return f"blackheart forge context {context.source} --contract {contract}"
