"""A construct-aware profile of what the model cannot read.

``coverage_for_contract`` reports *which* statement is unmodelled (file:line),
but not *what construct* it is, so it cannot say what to model next. This
classifies every unmodelled statement into a named construct, counts it, and
maps it to the objective categories it blinds -- the model's own backlog,
ranked by the bug classes it would unblind.

A construct is a *lead about the model*, never a finding: a gap is code the
model does not read, so a class it lists is a blind spot, not a claim that a bug
is there.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Optional

#: Objective categories (from ``objectives._OBJECTIVE_CATALOG``) a construct
#: blinds while the model cannot read it. ``("*",)`` blinds every class, so it
#: ranks first: a model that cannot read the construct is blind to everything
#: behind it.
CONSTRUCT_BLINDS: dict[str, tuple[str, ...]] = {
    "inline-assembly": ("*",),
    "unknown-guard-identifier": (
        "access-control", "auth-bypass", "privilege-escalation"),
    "unresolved-internal-call": (
        "accounting-manipulation", "asset-theft", "unbacked-debt"),
    "safeerc20-library-call": (
        "asset-theft", "silent-transfer-failure", "accounting-manipulation"),
    "unbounded-loop": ("denial-of-service", "accounting-manipulation"),
    "assignment-in-condition": ("accounting-manipulation", "access-control"),
    "struct-literal-write": ("accounting-manipulation", "state-inconsistency"),
    "delete-nested-mapping": ("accounting-manipulation", "access-control"),
    "return-of-unresolved-call": ("accounting-manipulation",),
    "try-catch": ("accounting-manipulation", "denial-of-service"),
    "break-continue": ("denial-of-service", "accounting-manipulation"),
    "other": ("*",),
}

#: The SafeERC20 wrappers whose *library* form is ``safeTransfer(token, ...)``.
_SAFE_ERC20 = (
    "safeTransferFrom", "safeTransfer", "safeApprove", "forceApprove",
    "safeIncreaseAllowance", "safeDecreaseAllowance")


def classify_statement(statement: str) -> str:
    """Name the construct an unmodelled statement uses, or ``"other"``.

    Conservative by design: a statement whose shape is not recognised is
    ``"other"`` (which blinds every class), never a guessed construct -- the
    profile must not overstate what it knows.
    """
    s = (statement or "").strip()
    if not s:
        return "other"
    if s.startswith("guard:"):
        return "unknown-guard-identifier"
    if s.startswith(_SAFE_ERC20):
        return "safeerc20-library-call"
    if s.startswith(("for ", "while ", "do ")):
        return "unbounded-loop"
    if s.startswith("break") or s.startswith("continue"):
        return "break-continue"
    if s.startswith("try ") or " catch " in s:
        return "try-catch"
    if "assembly" in s:
        return "inline-assembly"
    if s.startswith("return"):
        return "return-of-unresolved-call"
    if s.startswith("delete"):
        return "delete-nested-mapping"
    if s.startswith("_") and "(" in s:
        return "unresolved-internal-call"
    if "[" in s and "=" in s and "(" in s:
        return "struct-literal-write"
    return "other"


@dataclass(frozen=True)
class ConstructGap:
    construct: str
    count: int
    blinds: tuple[str, ...]
    examples: tuple[str, ...]
    functions: tuple[str, ...]

    def to_dict(self) -> dict:
        return {
            "construct": self.construct,
            "count": self.count,
            "blinds": list(self.blinds),
            "examples": list(self.examples),
            "functions": list(self.functions),
        }


@dataclass(frozen=True)
class ModelGapProfile:
    statement_gaps: int
    functions_modelled: int
    functions_total: int
    gaps: tuple[ConstructGap, ...]
    next_construct: str
    next_blinds: tuple[str, ...]

    def verdict_line(self) -> str:
        if not self.gaps:
            return "no unmodelled statement in the reachable surface"
        return (
            f"{self.statement_gaps} unmodelled statement(s) across "
            f"{len(self.gaps)} construct(s); model next: {self.next_construct} "
            f"(unblinds {', '.join(self.next_blinds)})")

    def to_dict(self) -> dict:
        return {
            "statement_gaps": self.statement_gaps,
            "functions_modelled": self.functions_modelled,
            "functions_total": self.functions_total,
            "next_construct": self.next_construct,
            "next_blinds": list(self.next_blinds),
            "gaps": [g.to_dict() for g in self.gaps],
        }


def profile_gaps(gaps: Iterable[dict], *,
                 functions: Iterable = ()) -> ModelGapProfile:
    """Rank a ledger's unmodelled statements by the bug classes they blind."""
    counts: dict[str, int] = {}
    examples: dict[str, list[str]] = {}
    funcs: dict[str, set[str]] = {}
    total = 0
    for gap in gaps:
        if gap.get("kind") != "statement":
            continue
        construct = classify_statement(gap.get("statement", ""))
        counts[construct] = counts.get(construct, 0) + 1
        total += 1
        ex = examples.setdefault(construct, [])
        if len(ex) < 3:
            ex.append(str(gap.get("statement", ""))[:100])
        funcs.setdefault(construct, set()).add(str(gap.get("function", "")))
    rows = [
        ConstructGap(
            construct=construct, count=count,
            blinds=CONSTRUCT_BLINDS.get(construct, ("*",)),
            examples=tuple(examples[construct]),
            functions=tuple(sorted(funcs[construct]))[:6])
        for construct, count in counts.items()
    ]
    # Rank by the number of bug classes the construct blinds, then frequency.
    rows.sort(key=lambda r: (-len(r.blinds), -r.count, r.construct))
    fn_list = list(functions)
    modelled = sum(1 for f in fn_list if getattr(f, "status", "") == "MODELLED")
    return ModelGapProfile(
        statement_gaps=total,
        functions_modelled=modelled,
        functions_total=len(fn_list),
        gaps=tuple(rows),
        next_construct=rows[0].construct if rows else "",
        next_blinds=rows[0].blinds if rows else ())


def profile_coverage(coverage) -> ModelGapProfile:
    """Profile one contract's coverage ledger."""
    return profile_gaps(coverage.gaps, functions=coverage.functions)


def profile_tree(path: str, *, contract: str = "", limit: int = 20
                 ) -> tuple[ModelGapProfile, tuple[str, ...]]:
    """Profile a source tree's unmodelled constructs, bounded at ``limit``."""
    from ..control import load_source_tree
    from .model_coverage import coverage_for_contract
    from .solidity import scan_source
    from .synthesize import synthesize

    files = load_source_tree(path)
    registry: dict = {}
    for rel, text in files.items():
        for surface in scan_source(text, rel):
            registry[surface.name] = surface
    names = [contract] if contract else sorted(registry)[:max(limit, 1)]
    gaps: list[dict] = []
    functions: list = []
    profiled: list[str] = []
    for name in names:
        surface = registry.get(name)
        if surface is None:
            continue
        try:
            target, report = synthesize(surface, registry=registry)
            cov = coverage_for_contract(surface, report, target, tree=registry)
        except Exception:  # noqa: BLE001 - one contract's failure is not the tree's
            continue
        gaps.extend(cov.gaps)
        functions.extend(cov.functions)
        profiled.append(name)
    return profile_gaps(gaps, functions=functions), tuple(profiled)
