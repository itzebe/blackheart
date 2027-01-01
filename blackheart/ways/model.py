"""Data model for the universal discovery playbook ("the ways in").

The playbook answers one question for any tree: which ways of looking apply
here, which of them ran, and what each one found. A technique is a *way of
looking*, never a fix. Nothing in this package edits, patches or remediates
code: finding and repairing are separate jobs, and this layer does only the
first.

Statuses are deliberately not interchangeable. ``APPLIED`` means a technique
ran here; ``DELEGATED`` means it applies but its command was named, not run;
``SKIPPED`` means the operator asked for it with ``--deep`` and the deep budget
was spent before it could run; ``NOT_APPLICABLE`` means the tree has nothing for
it to read; ``UNAVAILABLE`` means it needs something this host or tree does not
provide; ``ERROR`` means it raised, and an error is never a negative.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Sequence

APPLIED = "APPLIED"
DELEGATED = "DELEGATED"
SKIPPED = "SKIPPED"
NOT_APPLICABLE = "NOT_APPLICABLE"
UNAVAILABLE = "UNAVAILABLE"
ERROR = "ERROR"

LEADS = "LEADS"
NO_LEAD_IN_BOUND = "NO_LEAD_IN_BOUND"
INCOMPLETE = "INCOMPLETE"
BLIND = "BLIND"

IN_PROCESS = "in-process"
DELEGATED_EXEC = "delegated"
DEEP = "deep"


@dataclass(frozen=True)
class AdapterResult:
    """What one technique produced: its leads, its note, its coverage."""

    leads: tuple = ()
    note: str = ""
    incomplete: bool = False
    #: Overrides ``APPLIED`` when the runner has a more honest status.
    status: str = ""
    #: The changed files a technique identified. Only the delta runner sets it,
    #: and the playbook uses it to attribute every lead to the change.
    surface: tuple[str, ...] = ()


@dataclass(frozen=True)
class Technique:
    """One way of looking for a weakness, and what it needs to run.

    ``languages`` is ``("*",)`` when the technique reads any production file,
    otherwise the canonical language names it applies to. ``needs`` is free
    text shown to the operator (``"source"``, ``"model"``, ``"bytecode"``,
    ``"runtime"``, ``"git"``, ``"tool"``).
    """

    key: str
    name: str
    discovers: str
    needs: tuple[str, ...]
    languages: tuple[str, ...] = ("*",)
    executor: str = IN_PROCESS
    command: str = ""
    limitation: str = ""

    def applies_to(self, detected: Sequence[str]) -> bool:
        if not detected:
            return False
        if self.languages == ("*",):
            return True
        wanted = {language.casefold() for language in self.languages}
        return any(language.casefold() in wanted for language in detected)


@dataclass(frozen=True)
class WayLead:
    """A lead from one technique: a location, an evidence line, a question."""

    technique: str
    title: str
    category: str
    location: str
    evidence: str
    question: str
    severity: str = "medium"
    reachability: str = ""
    #: True when the lead sits on the surface changed since ``--since``. Set by
    #: the playbook, never by a runner: the delta is information, not a gate.
    delta: bool = False

    def identity(self) -> tuple[str, str, str]:
        return (self.technique, self.location, self.title)

    def to_dict(self) -> dict:
        return {
            "technique": self.technique,
            "title": self.title,
            "category": self.category,
            "location": self.location,
            "evidence": self.evidence,
            "question": self.question,
            "severity": self.severity,
            "reachability": self.reachability,
            "delta": self.delta,
        }


@dataclass
class TechniqueRun:
    """What one technique did on this tree."""

    technique: str
    status: str
    reason: str = ""
    leads: tuple[WayLead, ...] = ()
    seconds: float = 0.0
    incomplete: bool = False

    @property
    def ran(self) -> bool:
        return self.status == APPLIED

    def to_dict(self) -> dict:
        return {
            "technique": self.technique,
            "status": self.status,
            "reason": self.reason,
            "leads": [lead.to_dict() for lead in self.leads],
            "lead_count": len(self.leads),
            "seconds": round(self.seconds, 3),
            "incomplete": self.incomplete,
        }


@dataclass
class Report:
    """The playbook's answer: every technique, its status, and the leads."""

    root: str
    languages: tuple[str, ...] = ()
    tiers: dict[str, str] = field(default_factory=dict)
    runs: tuple[TechniqueRun, ...] = ()
    verdict: str = BLIND
    complete: bool = False
    notes: tuple[str, ...] = ()
    digest: str = ""

    @property
    def leads(self) -> tuple[WayLead, ...]:
        return tuple(lead for run in self.runs for lead in run.leads)

    @property
    def sites(self) -> int:
        """Distinct locations: two techniques flagging one line is one site."""
        return len({lead.location for lead in self.leads})

    def by_technique(self) -> dict[str, TechniqueRun]:
        return {run.technique: run for run in self.runs}

    def counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for run in self.runs:
            counts[run.status] = counts.get(run.status, 0) + 1
        return counts

    def to_dict(self) -> dict:
        return {
            "root": self.root,
            "languages": list(self.languages),
            "tiers": dict(self.tiers),
            "verdict": self.verdict,
            "complete": self.complete,
            "digest": self.digest,
            "counts": self.counts(),
            "lead_count": len(self.leads),
            "site_count": self.sites,
            "runs": [run.to_dict() for run in self.runs],
            "notes": list(self.notes),
            "note": (
                "A technique is a way of looking, never a fix. NO_LEAD_IN_BOUND "
                "means nothing was found inside this bound -- it is not a clean "
                "tree, and BLIND means no technique could read the tree at all."
            ),
        }
