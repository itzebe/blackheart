"""Turn a compound conjecture into an objective and certify the model pair.

A compound lead says a chain primitive sits next to a value-moving business
class. This makes the objective explicit -- ``chain:class:model`` -- and runs the
bounded-exhaustive certifier over the model and its guarded twin, so the pair is
either proven broken-and-guarded or refused. That is the "chain-specific plus
business logic" shape, and it reuses :mod:`blackheart.assurance.certify`.

What a status means, exactly:

* ``CERTIFIED_BREAK`` -- the model has a length-optimal counterexample and the
  guarded twin has none. The *model pair* is sound; the target is unproven.
* ``CERTIFIED_SAFE`` -- exhaustive to the depth and no counterexample. A
  statement about the model at that depth, never about the target.
* ``INCOMPLETE`` -- the search hit its bound without closing. Not a result.
* ``MODEL_UNSOUND`` -- the guarded twin broke too. Nothing from this pair is
  usable until the corpus is fixed.
* ``UNMODELLED`` -- the class has no executable model.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..assurance.certify import CertifyConfig, certify
from ..invariants import make_target
from ..toolchain.enforce import self_test_authority
from .plan import Conjecture, Plan

CERTIFIED_BREAK = "CERTIFIED_BREAK"
CERTIFIED_SAFE = "CERTIFIED_SAFE"
INCOMPLETE = "INCOMPLETE"
MODEL_UNSOUND = "MODEL_UNSOUND"
UNMODELLED = "UNMODELLED"
ERROR = "ERROR"


@dataclass(frozen=True)
class Certification:
    category: str
    objective: str
    vulnerable: str
    guarded: str
    status: str
    depth: int
    sequences: int = 0
    detail: str = ""

    def to_dict(self) -> dict:
        return {"category": self.category, "objective": self.objective,
                "vulnerable": self.vulnerable, "guarded": self.guarded,
                "status": self.status, "depth": self.depth,
                "sequences": self.sequences, "detail": self.detail}


@dataclass
class CertifyReport:
    root: str
    rows: list[Certification] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def counts(self) -> dict[str, int]:
        keys = (CERTIFIED_BREAK, CERTIFIED_SAFE, INCOMPLETE, MODEL_UNSOUND,
                UNMODELLED, ERROR)
        return {key: sum(1 for row in self.rows if row.status == key) for key in keys}

    def to_dict(self) -> dict:
        return {"root": self.root, "rows": [row.to_dict() for row in self.rows],
                "counts": self.counts(), "notes": list(self.notes),
                "doctrine": ("a certificate is about the model pair at the stated "
                             "depth, never about the target code")}


def _certify(name: str, depth: int):
    with self_test_authority(f"lessons certify: {name}"):
        return certify(make_target(name),
                       CertifyConfig(max_depth=depth, price_findings=False))


def _one(conjecture: Conjecture, depth: int) -> Certification:
    objective = f"{conjecture.chain or 'any'}:{conjecture.category}:{conjecture.model}"
    if not conjecture.model:
        return Certification(conjecture.category, objective, "", "", UNMODELLED, depth,
                             detail="no executable model for this class")
    try:
        vulnerable = _certify(conjecture.model, depth)
        guarded = _certify(conjecture.guarded, depth) if conjecture.guarded else None
    except Exception as exc:  # a model that cannot run is a corpus error, reported
        return Certification(conjecture.category, objective, conjecture.model,
                             conjecture.guarded, ERROR, depth,
                             detail=f"{type(exc).__name__}: {exc}")
    sequences = vulnerable.sequences_tested
    if guarded is not None and guarded.broke:
        return Certification(conjecture.category, objective, conjecture.model,
                             conjecture.guarded, MODEL_UNSOUND, depth, sequences,
                             detail="the guarded twin broke too; the pair is defective")
    if vulnerable.broke:
        return Certification(conjecture.category, objective, conjecture.model,
                             conjecture.guarded, CERTIFIED_BREAK, depth, sequences,
                             detail=f"{len(vulnerable.violations)} counterexample(s)")
    if vulnerable.exhaustive:
        return Certification(conjecture.category, objective, conjecture.model,
                             conjecture.guarded, CERTIFIED_SAFE, depth, sequences,
                             detail="no counterexample within the bound")
    return Certification(conjecture.category, objective, conjecture.model,
                         conjecture.guarded, INCOMPLETE, depth, sequences,
                         detail=vulnerable.truncated_reason or "the search did not close")


def certify_plan(plan: Plan, *, depth: int = 3,
                 only_compounds: bool = True) -> CertifyReport:
    """Certify each objective's model pair once."""
    report = CertifyReport(root=plan.root)
    done: set[str] = set()
    for conjecture in plan.conjectures:
        if only_compounds and conjecture.origin != "compound":
            continue
        if not conjecture.category or conjecture.category in done:
            continue
        done.add(conjecture.category)
        report.rows.append(_one(conjecture, depth))
    report.rows.sort(key=lambda row: (row.status != CERTIFIED_BREAK, row.category))
    if not report.rows:
        report.notes.append(
            "no compound conjecture to certify: the chain matrix found no primitive "
            "next to a value-moving business class in this tree")
    report.notes.append(
        "CERTIFIED_SAFE means the model has no counterexample at the depth; it is "
        "not a statement about the target code")
    return report


def render(report: CertifyReport) -> str:
    counts = ", ".join(f"{key} {value}" for key, value in report.counts().items() if value)
    lines = [f"objective certificates: {report.root}",
             f"objectives: {len(report.rows)} ({counts or 'none'})"]
    for row in report.rows:
        lines.append(f"  [{row.status:16}] depth {row.depth}  {row.objective}  "
                     f"{row.detail}")
    lines.extend(f"note: {note}" for note in report.notes)
    return "\n".join(lines)
