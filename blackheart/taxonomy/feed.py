"""Reconcile the bug-class ledger with a live incident corpus.

The taxonomy table answers "of every known bug type, which does this system
open?". That answer is only as current as the list it was written from, so it is
checked against reality: a public incident feed's techniques are mapped onto the
ledger's own rows, and any technique the ledger does not place is a
**missing class** -- a gap with exit 2, never a blank.

Three outcomes, each honest in its own way:

``MODELLED`` / ``LEAD`` / ``NAMED_GAP``
    the technique lands on a taxonomy row (via its objective category, or via an
    out-of-scope row's declared kind). A `NAMED_GAP` row still counts as *placed*:
    the engine says it does not open the class, which is a statement, not a
    silence.
``DECLARED``
    the technique is not a contract state machine at all (a stolen key, a
    phishing page, a hijacked DNS) and the ledger declares that kind in an
    ``OUT_OF_SCOPE`` row. Counted, never hidden.
``MISSING_CLASS``
    no row covers it. The corpus knows a class the ledger does not. This is the
    fail-closed state and it exits 2.

The corpus is read from a shipped snapshot by default (offline, deterministic, so
CI can enforce it) and from the live feed on request. The snapshot is the
denominator: it records what was true when it was taken, with its date.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from . import OUT_OF_SCOPE, BugClass, _TABLE

#: The shipped snapshot: the live feed's technique counts, with the date taken.
DATA = Path(__file__).parent / "data" / "incidents_techniques.json"

PLACED = "PLACED"
DECLARED = "DECLARED"
MISSING_CLASS = "MISSING_CLASS"
OUTCOMES = (PLACED, DECLARED, MISSING_CLASS)


@dataclass(frozen=True)
class Reconciliation:
    """One technique from the corpus, and the taxonomy row(s) that place it."""

    technique: str
    incidents: int
    outcome: str
    rows: tuple[str, ...] = ()
    category: str = ""
    kind: str = ""

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"technique": self.technique, "incidents": self.incidents,
                               "outcome": self.outcome}
        if self.rows:
            out["rows"] = list(self.rows)
        if self.category:
            out["category"] = self.category
        if self.kind:
            out["kind"] = self.kind
        return out


@dataclass
class FeedReport:
    rows: list[Reconciliation] = field(default_factory=list)
    incidents: int = 0
    source: str = ""
    retrieved_at: str = ""
    unavailable: str = ""

    @property
    def missing(self) -> tuple[Reconciliation, ...]:
        return tuple(r for r in self.rows if r.outcome == MISSING_CLASS)

    def by(self, outcome: str) -> tuple[Reconciliation, ...]:
        return tuple(r for r in self.rows if r.outcome == outcome)

    def mass(self, outcome: str) -> int:
        return sum(r.incidents for r in self.by(outcome))

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "retrieved_at": self.retrieved_at,
            "incidents": self.incidents,
            "techniques": len(self.rows),
            "outcomes": {o: {"techniques": len(self.by(o)), "incidents": self.mass(o)}
                         for o in OUTCOMES},
            "rows": [r.to_dict() for r in self.rows],
            "missing": [r.technique for r in self.missing],
            "unavailable": self.unavailable,
            "note": ("a MISSING_CLASS is a gap with exit 2: the corpus knows a class "
                     "the ledger does not place"),
        }


def recorded(path: Optional[Path] = None) -> dict[str, Any]:
    """The shipped snapshot of the live corpus (technique -> incident count)."""
    return json.loads(Path(path or DATA).read_text(encoding="utf-8"))


_STOP = frozenset({"of", "the", "a", "an", "and", "in", "for", "to", "on", "with",
                  "or", "not", "via"})


def _tokens(text: str) -> set[str]:
    return {t for t in re.split(r"[^a-z0-9]+", text.lower())
            if t and t not in _STOP and len(t) > 2}


def title_match(technique: str) -> tuple[BugClass, ...]:
    """The rows whose title carries the technique's own words, best match first.

    Two shared significant tokens, or the single token of a one-word technique, is
    a match. It is deliberately crude and deliberately conservative: a technique
    the ledger already names ("Arbitrary External Call" beside "Unchecked external
    call") is placed on that row whatever its status, because a LEAD row is a
    statement -- the engine produces a triaged lead for it -- and not a silence.
    """
    tokens = _tokens(technique)
    if not tokens:
        return ()
    scored: list[tuple[int, BugClass]] = []
    for bug in _TABLE:
        hit = len(tokens & _tokens(bug.title))
        if hit >= 2 or (len(tokens) == 1 and hit == 1):
            scored.append((hit, bug))
    if not scored:
        return ()
    best = max(hit for hit, _ in scored)
    return tuple(bug for hit, bug in scored if hit == best)


def rows_for_category(category: str) -> tuple[BugClass, ...]:
    """The taxonomy rows that claim this objective category."""
    return tuple(bug for bug in _TABLE if bug.category == category)


def declares_kind(kind: str) -> bool:
    """Does an ``OUT_OF_SCOPE`` row declare this kind of out-of-scope class?"""
    return any(bug.status == OUT_OF_SCOPE and bug.belongs_to == kind for bug in _TABLE)


def reconcile_technique(technique: str, incidents: int = 0,
                        description: str = "") -> Reconciliation:
    """Place one technique against the ledger, or report it as a missing class."""
    from ..lessons.incident_classes import (
        MODELLED,
        NOT_A_CONTRACT_MODEL,
        classify_technique,
        off_chain_kind,
    )

    rows = title_match(technique)
    if rows:
        category = next((b.category for b in rows if b.category), "")
        return Reconciliation(technique, incidents, PLACED,
                              rows=tuple(b.key for b in rows), category=category)
    disposition, category, _ = classify_technique(technique, description)
    if disposition == MODELLED and category:
        rows = rows_for_category(category)
        if rows:
            return Reconciliation(technique, incidents, PLACED,
                                  rows=tuple(b.key for b in rows), category=category)
        return Reconciliation(technique, incidents, MISSING_CLASS, category=category)
    if disposition == NOT_A_CONTRACT_MODEL:
        kind = off_chain_kind(technique, description)
        if kind and declares_kind(kind):
            return Reconciliation(technique, incidents, DECLARED, kind=kind)
        return Reconciliation(technique, incidents, MISSING_CLASS, kind=kind)
    return Reconciliation(technique, incidents, MISSING_CLASS)


def reconcile(counts: dict[str, int], *, source: str = "",
              retrieved_at: str = "") -> FeedReport:
    """Reconcile a technique->count map against the ledger."""
    rows = [reconcile_technique(name, int(n)) for name, n in counts.items()
            if name and name.strip().lower() not in {"unknown", "n/a", "-"}]
    rows.sort(key=lambda r: (-r.incidents, r.technique))
    return FeedReport(rows=rows, incidents=sum(int(n) for n in counts.values()),
                      source=source, retrieved_at=retrieved_at)


def recorded_report() -> FeedReport:
    """The shipped snapshot, reconciled (offline; what CI and the doctor read)."""
    snapshot = recorded()
    return reconcile(snapshot.get("techniques") or {},
                     source=snapshot.get("source", ""),
                     retrieved_at=snapshot.get("retrieved_at", ""))


def live_report(*, url: str = "", cache_dir: Optional[str] = None,
                offline: bool = False) -> FeedReport:
    """The live feed, reconciled. An unreadable feed is unavailable, not empty."""
    from ..lessons.incident_classes import HACKS_URL, read_ledger

    report = read_ledger(url or HACKS_URL, cache_dir=cache_dir, offline=offline)
    if report.unavailable:
        return FeedReport(source=report.source, retrieved_at=report.retrieved_at,
                          unavailable=report.unavailable)
    counts: dict[str, int] = {}
    for row in report.rows:
        counts[row.technique] = counts.get(row.technique, 0) + row.incidents
    return reconcile(counts, source=report.source,
                     retrieved_at=report.retrieved_at)


def incident_mass_by_category(path: Optional[Path] = None) -> dict[str, int]:
    """Recorded incidents per modelled category, for the ledger's own render."""
    snapshot = recorded(path)
    out: dict[str, int] = {}
    for name, count in (snapshot.get("techniques") or {}).items():
        row = reconcile_technique(name, int(count))
        if row.outcome == PLACED and row.category:
            out[row.category] = out.get(row.category, 0) + int(count)
    return out


def render(report: FeedReport) -> str:
    if report.unavailable:
        return (f"SOURCE_UNAVAILABLE: {report.source}: {report.unavailable}\n"
                "the corpus was not read, so nothing is known about it")
    lines = [
        f"incident-class reconciliation: {report.incidents} incident(s) from "
        f"{report.source or 'the recorded snapshot'}",
        f"retrieved {report.retrieved_at}",
        "",
        f"{len(report.rows)} technique(s): "
        + ", ".join(f"{o} {len(report.by(o))}" for o in OUTCOMES),
        "incident mass: "
        + ", ".join(f"{o} {report.mass(o)}" for o in OUTCOMES if report.by(o)),
    ]
    if report.missing:
        lines.append("")
        lines.append("## MISSING_CLASS -- the corpus knows a class the ledger does not place")
        for row in report.missing:
            detail = f"category={row.category}" if row.category else f"kind={row.kind or '?'}"
            lines.append(f"  {row.incidents:5}  {row.technique[:44]:46} {detail}")
    declared = report.by(DECLARED)
    if declared:
        lines.append("")
        lines.append("## DECLARED -- out of scope by doctrine, counted not hidden")
        for row in declared:
            lines.append(f"  {row.incidents:5}  {row.technique[:44]:46} {row.kind}")
    return "\n".join(lines)
