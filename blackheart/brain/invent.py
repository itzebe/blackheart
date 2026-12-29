"""When no invariant can express a shape, propose the class that would.

The bug factory generates bugs the engine already knows how to catch. This is the
other direction: it reads the model's *own* backlog -- the constructs it could not
read, with the bug classes each one blinds -- and proposes the class that would
express them, so the engine can learn a new bug instead of only replaying the old
ones.

A proposal is a plan, never a model. It names the construct, the classes it
blinds, the invariant family that would express it and the twin that would prove
it, and it writes a failing-first test so the next session starts from red. It
never appends to the registry, never declares coverage and never calls itself a
finding -- generating a model is exactly the work that must not be automated into
existence.

**A construct an existing reader already covers is not work to build.** The
escalation table (``escalation.SHAPE_REMEDIES``) says which engine or front end
reads each construct, so a proposal that has a remedy names it and sends the next
session to ``model-gaps --escalate`` instead of proposing a model that already
exists. Only a construct no reader covers is a model to build.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from .belief import Belief

#: Which invariant family would express a construct, read from the classes it
#: blinds. A construct that blinds accounting is a conservation-shaped class; one
#: that blinds authorization is an authority class. It is a *hint* for the next
#: session, not a derivation: deriving it is the work.
_FAMILY_HINT = (
    ("authorization", "authorization:<slot> (a writer must not change a trust root unguarded)"),
    ("accounting", "conservation:<ledger>-<total> (a movement must be a transfer, not a creation)"),
    ("solvency", "solvency:<ledger>-<asset> (the backing must cover the claims)"),
    ("oracle", "stale-rate-settlement (a cached rate must not settle a live one)"),
    ("reentrancy", "conservation across a re-entrant frame (a callback must not double-spend)"),
    ("callback", "conservation across a re-entrant frame (a callback must not double-spend)"),
)


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") or "unclassified"


def _family(blinds: tuple[str, ...]) -> str:
    for blind in blinds:
        low = blind.lower()
        for needle, family in _FAMILY_HINT:
            if needle in low:
                return family
    return "a new state relation (no existing family names this class)"


@dataclass(frozen=True)
class Proposal:
    key: str
    construct: str
    count: int
    example: str
    blinds: tuple[str, ...]
    invariant: str
    why: str
    #: The readers that already cover this construct (an engine or a front end),
    #: read from the escalation table. Empty means the model is the work.
    remedy: tuple[str, ...] = ()
    scaffold: str = ""

    @property
    def covered(self) -> bool:
        return bool(self.remedy)

    def to_dict(self) -> dict:
        return {"key": self.key, "construct": self.construct, "count": self.count,
                "example": self.example, "blinds": list(self.blinds),
                "invariant": self.invariant, "why": self.why,
                "remedy": list(self.remedy), "covered": self.covered,
                "scaffold": self.scaffold}


@dataclass
class InventionReport:
    source: str
    statements: int = 0
    constructs: int = 0
    proposals: list[Proposal] = field(default_factory=list)
    note: str = ""

    def to_dict(self) -> dict:
        return {"source": self.source, "statements": self.statements,
                "constructs": self.constructs,
                "proposals": [p.to_dict() for p in self.proposals],
                "note": self.note}

    def render(self) -> str:
        lines = [f"brain invent: {self.source}",
                 f"{self.statements} unmodelled statement(s) across "
                 f"{self.constructs} construct(s)"]
        for p in self.proposals:
            lines.append(f"  {p.construct:<28} x{p.count:<3} blinds "
                         f"{', '.join(p.blinds) or 'every class'}")
            if p.covered:
                lines.append(f"    -> already readable by {', '.join(p.remedy)}: "
                             f"run `blackheart model-gaps --escalate` first")
            else:
                lines.append(f"    -> build: {p.invariant}")
            lines.append(f"       example: {p.example}")
            if p.scaffold:
                lines.append(f"       scaffold: {p.scaffold}")
        if not self.proposals:
            lines.append(f"  nothing to propose: {self.note}")
        return "\n".join(lines)


def _remedy(construct: str) -> tuple[str, ...]:
    """The readers the escalation table already names for this construct."""
    try:
        from ..escalation import SHAPE_REMEDIES
    except Exception:  # noqa: BLE001 -- no table is not a claim of no reader
        return ()
    return tuple(SHAPE_REMEDIES.get(construct, ()))


def _scaffold(proposal: Proposal, out: Path, source: str) -> str:
    path = out / f"test_{proposal.key}.py"
    path.write_text(
        '"""Failing-first scaffold for a proposed bug class -- written by '
        '`blackheart brain invent`.\n\n'
        f'Construct: {proposal.construct} ({proposal.count}x)\n'
        f'Blinds: {", ".join(proposal.blinds) or "every class"}\n'
        f'Example: {proposal.example}\n'
        + (f"Already readable by {', '.join(proposal.remedy)}: run "
           "`blackheart model-gaps --escalate` before writing a model.\n"
           if proposal.covered else
           "No reader covers this construct: the model is the work.\n")
        + "\nImplement the invariant and the guarded twin, then delete the skip.\n"
        '"""\n\n'
        "import pytest\n\n"
        "pytestmark = pytest.mark.skip(reason=\"no model yet: this class is "
        "proposed, not implemented\")\n\n\n"
        "def test_the_proposed_class_is_expressed_and_discriminates() -> None:\n"
        f"    # Derive {proposal.invariant!r} on the target and prove the\n"
        "    # guarded twin holds it.\n"
        f"    source = {source!r}\n"
        "    assert source\n"
        "    raise AssertionError('model not implemented')\n",
        encoding="utf-8")
    return str(path)


def invent(source: str, *, contract: str = "", out: str = "",
           min_count: int = 2) -> InventionReport:
    """Mine the model's backlog for classes it cannot express yet.

    The backlog is the coverage ledger's own ``gap_summary``: every unmodelled
    statement already classified into the construct it uses, with the objective
    classes it blinds. Re-classifying would be a second opinion, so this reads
    the ledger rather than re-deriving it.
    """
    try:
        belief = Belief.observe(source, contract=contract, scan=False)
    except Exception as exc:  # noqa: BLE001 - a tree with no model has no backlog
        return InventionReport(source=source,
                               note=f"no model was derived, so there is no "
                                    f"backlog to mine: {exc}")
    statement_rows = [g for g in belief.gaps if g.get("kind") == "statement"]
    function_rows = [g for g in belief.gaps if g.get("kind") == "function"]
    report = InventionReport(
        source=source,
        statements=sum(int(g.get("gaps", 0)) for g in statement_rows),
        constructs=len(statement_rows))
    if not statement_rows:
        report.note = ("the model read every reachable statement; invention has "
                       "nothing to mine -- which is not a claim that the target "
                       "is safe")
        return report
    out_dir = Path(out) if out else None
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
    for gap in statement_rows:
        count = int(gap.get("gaps", 0))
        construct = str(gap.get("construct", "")) or "other"
        if count < min_count:
            continue
        remedy = _remedy(construct)
        proposal = Proposal(
            key=_slug(construct), construct=construct, count=count,
            example=str(gap.get("example", "")), blinds=tuple(gap.get("blinds") or ()),
            invariant=_family(tuple(gap.get("blinds") or ())),
            why=(f"the model cannot read {count} statement(s) of this "
                 f"construct, so every class they blind is invisible to every "
                 f"engine"
                 + (f"; it is already readable by {', '.join(remedy)}"
                    if remedy else "; no reader in this repository covers it")),
            remedy=remedy)
        if out_dir is not None:
            proposal = Proposal(**{**proposal.__dict__,
                                   "scaffold": _scaffold(proposal, out_dir, source)})
        report.proposals.append(proposal)
    if not report.proposals:
        report.note = (f"{len(statement_rows)} construct(s) present but none "
                       f"recurs {min_count} times; a one-off is not a class")
    elif function_rows:
        report.note = (f"{sum(int(g.get('gaps', 0)) for g in function_rows)} "
                       f"function(s) also fell with these constructs; the "
                       f"construct is the work, not the function count")
    return report


__all__ = ["InventionReport", "Proposal", "Verification", "invent",
           "verify_construct"]


# --------------------------------------------------------------------------- #
# The loop closes: a proposal is verified against the model that replaced it.
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Verification:
    """Whether a proposed class is still missing from the model.

    ``invent`` proposes; a human implements the model (that step is the work, by
    design -- a generated model is a fake model). This is the other end of that
    loop: it re-reads the model's own backlog and says whether the construct the
    proposal named is gone. The statuses are deliberately narrow.

    ``CLOSED``      the classifier no longer reports an unmodelled statement of
                    this construct: either the model now reads it or the code that
                    carried it is gone. The note says which the evidence supports.
    ``REDUCED``     fewer of them, but not none -- a partial model is not a closed
                    gap.
    ``OPEN``        still at the proposed count.
    ``REGRESSED``   more than the proposal recorded, so the model got worse.
    """

    construct: str
    was: int
    now: int
    status: str
    blinds: tuple[str, ...] = ()
    #: The blinded classes that the class ledger now has a modelled pair for, when
    #: the proposal named them.
    classes_covered: tuple[str, ...] = ()
    note: str = ""

    def to_dict(self) -> dict:
        return {"construct": self.construct, "was": self.was, "now": self.now,
                "status": self.status, "blinds": list(self.blinds),
                "classes_covered": list(self.classes_covered),
                "note": self.note}

    def render(self) -> str:
        lines = [f"invent verify: {self.construct}",
                 f"  proposed at: {self.was} unmodelled statement(s)",
                 f"  model now:   {self.now}",
                 f"  status:      {self.status}"]
        if self.blinds:
            if "*" in self.blinds:
                lines.append("  blinds:      every class (the construct defeats the "
                             "whole model), so opening it is model work, not a "
                             "class-specific pair")
            else:
                covered = (f"{len(self.classes_covered)}/{len(self.blinds)} now have "
                           f"a modelled pair") if self.classes_covered else (
                    f"none of {len(self.blinds)} has a modelled pair yet")
                lines.append(f"  blinds:      {', '.join(self.blinds)} ({covered})")
        if self.note:
            lines.append(f"  note:        {self.note}")
        lines.append("  a construct that no longer appears is read by the model or "
                     "absent from the code -- never by itself a claim of coverage")
        return "\n".join(lines)


def verify_construct(source: str, construct: str, *, was: int = 0,
                     contract: str = "", min_count: int = 2) -> Verification:
    """Re-read the model's backlog and say whether ``construct`` is still missing.

    ``was`` is the count the proposal recorded (``invent`` prints it). With no
    ``was`` the status compares against ``min_count`` -- the threshold that made
    the construct a class in the first place -- and says so.
    """
    from ..invariants.coverage import modelled_categories

    try:
        belief = Belief.observe(source, contract=contract, scan=False)
    except Exception as exc:  # noqa: BLE001 - no model is a stated reason
        return Verification(construct=construct, was=was, now=0, status="UNKNOWN",
                            note=f"no model was derived, so nothing was verified: {exc}")
    row = next((g for g in belief.gaps
                if g.get("kind") == "statement"
                and str(g.get("construct", "")) == construct), None)
    now = int(row.get("gaps", 0)) if row else 0
    blinds = tuple(row.get("blinds") or ()) if row else ()
    baseline = was or min_count
    if now == 0:
        status = "CLOSED"
        note = ("the model reports no unmodelled statement of this construct; the "
                "code that carried it is modelled or gone")
    elif was and now > was:
        status = "REGRESSED"
        note = f"the construct grew from {was} to {now}"
    elif now < baseline:
        status = "REDUCED"
        note = ("below the proposal's count but not zero; a partial model is not a "
                "closed gap")
    else:
        status = "OPEN"
        note = ("still at the proposed count: the model does not read it yet"
                if not was else "unchanged since the proposal")
    modelled = set(modelled_categories())
    covered = tuple(c for c in blinds if c in modelled)
    return Verification(construct=construct, was=was, now=now, status=status,
                        blinds=blinds, classes_covered=covered, note=note)
