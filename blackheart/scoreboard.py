"""The honest funnel: candidates -> submitted -> accepted -> paid.

A scoreboard is only worth having if it cannot lie. This one reads two real
ledgers and nothing else:

* the **bounty ledger** (``BountyLedger``) for candidate evaluations, so the
  candidate counts are the program-specific outcomes the gate actually produced;
* an append-only, hash-chained **outcome ledger** for the external facts only the
  operator knows -- a submission was sent, a program accepted or rejected it, a
  payout arrived.

A rate whose denominator is zero is ``None`` and renders as ``—``, never ``0%``:
0 of 0 is not a failure rate. An empty outcome ledger says so, rather than
inventing a conversion. The ledger is append-only and verifiable
(:meth:`Scoreboard.verify`), so a hand-edited score cannot pass as real.

Nothing here submits anything, and nothing here decides eligibility: the bounty
gate does that, and its dispositions are read, not recomputed.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .chainedlog import ChainedLog
from .models import utcnow

__all__ = [
    "EVENTS",
    "OutcomeEvent",
    "Scoreboard",
    "render_scoreboard",
]

#: The external facts an operator records. A finding may have several.
EVENTS = (
    "SUBMITTED",
    "ACCEPTED",
    "REJECTED",
    "PAID",
    "DUPLICATE",
    "INFORMATIONAL",
)


@dataclass(frozen=True)
class OutcomeEvent:
    finding_id: str
    program: str
    event: str
    amount: float = 0.0
    currency: str = "USD"
    note: str = ""
    recorded_at: str = field(default_factory=utcnow)

    def to_dict(self) -> dict:
        return {
            "finding_id": self.finding_id,
            "program": self.program,
            "event": self.event,
            "amount": self.amount,
            "currency": self.currency,
            "note": self.note,
            "recorded_at": self.recorded_at,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "OutcomeEvent":
        return cls(
            finding_id=str(data["finding_id"]),
            program=str(data["program"]),
            event=str(data["event"]),
            amount=float(data.get("amount") or 0.0),
            currency=str(data.get("currency") or "USD"),
            note=str(data.get("note") or ""),
            recorded_at=str(data.get("recorded_at") or utcnow()),
        )


def _rate(numerator: int, denominator: int) -> Optional[float]:
    if denominator <= 0:
        return None
    return round(numerator / denominator, 3)


def _candidate_counts(bounty_dir: str) -> dict[str, int]:
    if not bounty_dir:
        return {}
    path = Path(bounty_dir) / "evaluations.jsonl"
    if not path.exists():
        return {}
    from .bounty import BountyLedger, Evaluation

    latest: dict[tuple[str, str], Evaluation] = {}
    for evaluation in sorted(BountyLedger(bounty_dir).all(),
                             key=lambda e: e.evaluated_at):
        latest[(evaluation.program, evaluation.finding_id)] = evaluation
    counts: dict[str, int] = {}
    for evaluation in latest.values():
        counts[evaluation.outcome] = counts.get(evaluation.outcome, 0) + 1
    return counts


class Scoreboard:
    """Two ledgers in, one honest funnel out."""

    def __init__(self, root: str | os.PathLike = "research/private/scoreboard"
                 ) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.outcomes = ChainedLog(self.root / "outcomes.jsonl")
        self.path = self.outcomes.path

    def record(self, finding_id: str, program: str, event: str, *,
               amount: float = 0.0, currency: str = "USD",
               note: str = "", gate_outcome: object = None) -> OutcomeEvent:
        """Append one external fact. A SUBMITTED fact may carry its gate outcome.

        Recording a submission is an operator attestation, so it is allowed
        without a gate -- but when a gate outcome is supplied and it is not
        ``A_SUBMISSION_READY``, the submission is refused: the scoreboard must
        never count a candidate the official gate rejected. The most common
        rejection is a missing or unknown duplicate check, which the gate names.
        """
        name = str(event or "").upper()
        if name not in EVENTS:
            raise ValueError(
                f"unknown outcome event {event!r}; choose one of {', '.join(EVENTS)}")
        if not finding_id or not program:
            raise ValueError("finding_id and program are required")
        if name == "SUBMITTED" and gate_outcome is not None:
            if not getattr(gate_outcome, "submission_ready", False):
                blockers = "; ".join(getattr(gate_outcome, "blockers", []) or [])
                disposition = getattr(gate_outcome, "disposition", "unassessed")
                raise ValueError(
                    f"the gate says {disposition}, not A_SUBMISSION_READY"
                    + (f": {blockers}" if blockers else "")
                    + "; do not count an unready candidate as submitted")
            note = (note + f" [gate: {getattr(gate_outcome, 'disposition', '')}]").strip()
        record = OutcomeEvent(
            finding_id=str(finding_id), program=str(program), event=name,
            amount=float(amount or 0.0), currency=str(currency or "USD"),
            note=str(note or ""))
        self.outcomes.append(f"{record.finding_id}:{record.event}", record.to_dict())
        return record

    def events(self) -> list[OutcomeEvent]:
        out: list[OutcomeEvent] = []
        for content in self.outcomes.state().values():
            try:
                out.append(OutcomeEvent.from_dict(content))
            except (KeyError, TypeError, ValueError):
                continue
        return sorted(out, key=lambda e: e.recorded_at)

    def verify(self) -> dict:
        return self.outcomes.verify_integrity()

    def funnel(self, *, bounty_dir: str = "") -> dict:
        events = self.events()
        by_event: dict[str, list[OutcomeEvent]] = {}
        for event in events:
            by_event.setdefault(event.event, []).append(event)

        def ids(name: str) -> set[str]:
            return {e.finding_id for e in by_event.get(name, [])}

        submitted, accepted = ids("SUBMITTED"), ids("ACCEPTED")
        paid_events = by_event.get("PAID", [])
        paid = {e.finding_id for e in paid_events}
        candidates = _candidate_counts(bounty_dir)
        payable = int(candidates.get("VALID_AND_PAYABLE", 0))
        notes: list[str] = []
        if not events:
            notes.append("no external outcomes recorded: the funnel stops at candidates")
        return {
            "candidates": candidates,
            "candidate_total": sum(candidates.values()),
            "payable": payable,
            "submitted": len(submitted),
            "accepted": len(accepted),
            "paid": len(paid),
            "rejected": len(ids("REJECTED")),
            "duplicates": len(ids("DUPLICATE")),
            "paid_amount": round(sum(e.amount for e in paid_events), 2),
            "currency": sorted({e.currency for e in paid_events}) or ["USD"],
            "rates": {
                "submitted_per_payable": _rate(len(submitted), payable),
                "accepted_per_submitted": _rate(len(accepted), len(submitted)),
                "paid_per_accepted": _rate(len(paid), len(accepted)),
            },
            "notes": notes,
        }


def render_scoreboard(funnel: dict) -> str:
    """Plain text. Zero denominators are ``—``; no rate is invented."""
    lines = ["candidates (bounty ledger)"]
    if funnel["candidate_total"]:
        for outcome, count in sorted(funnel["candidates"].items()):
            lines.append(f"  {outcome:34} {count}")
    else:
        lines.append("  no evaluations recorded")
    lines.append("")
    lines.append("funnel")
    for label in ("payable", "submitted", "accepted", "paid"):
        lines.append(f"  {label:10} {funnel[label]}")
    lines.append(f"  paid amount {funnel['paid_amount']} "
                 f"{'/'.join(funnel['currency'])}")
    lines.append("")
    lines.append("rates")
    for label, key in (
        ("submitted/payable", "submitted_per_payable"),
        ("accepted/submitted", "accepted_per_submitted"),
        ("paid/accepted", "paid_per_accepted"),
    ):
        value = funnel["rates"][key]
        lines.append(f"  {label:20} {'—' if value is None else f'{value:.1%}'}")
    for note in funnel["notes"]:
        lines.append(f"note: {note}")
    return "\n".join(lines)
