"""Benchmark cases and the honest outcome of running one.

A case is a claim about the world ("this contract was drained in 2023 by a
donation that desynced its accounting"), the source to search, and the shape a
correct witness has. A run is the pipeline's verdict on it, reduced to one of six
outcomes. Nothing here upgrades a verdict: a search that was cut short is
``BUDGET_EXHAUSTED``, never ``NO_VIOLATION``, and a witness that breaks something
other than the case's contract is ``HIT_ELSEWHERE``, not a hit.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Optional

#: The contracts the pipeline must name for a witness to count as the case's own.
#: A case that names none accepts any witness (used only by training cases).
DEFAULT_DEPTH = 4
DEFAULT_BUDGET = 200_000


class Outcome(str, Enum):
    """What a run established, in the terms a scorecard needs."""

    HIT = "HIT"
    HIT_ELSEWHERE = "HIT_ELSEWHERE"
    NO_VIOLATION = "NO_VIOLATION"
    #: A patched twin that stayed clean. This is the *correct* behaviour of a
    #: control, so it is never a hit: counting it as one inflated the recall
    #: ("10 of 13 cases reproduced" included three clean controls).
    CONTROL_CLEAN = "CONTROL_CLEAN"
    #: A patched twin that reported a violation: the engine cannot tell the bug
    #: from its fix, so the case is not credited.
    FALSE_POSITIVE = "FALSE_POSITIVE"
    BUDGET_EXHAUSTED = "BUDGET_EXHAUSTED"
    #: The host killed the process before it reached a verdict (a SIGKILL, an
    #: OOM kill, a container reclaim). It is not a miss -- nothing about the
    #: engine was established -- and it is never a clean result.
    HOST_KILLED = "HOST_KILLED"
    UNMODELLED = "UNMODELLED"
    ERROR = "ERROR"
    #: The pinned source does not contain the function the incident was about.
    #: Counting that as a recall miss would blame the engine for a bad pin.
    INVALID_SOURCE = "INVALID_SOURCE"

    @property
    def is_hit(self) -> bool:
        return self is Outcome.HIT


@dataclass(frozen=True)
class Case:
    """One benchmark case, as declared in the manifest."""

    id: str
    title: str
    klass: str
    contract: str
    #: ``historical`` (a real incident) or ``training`` (deliberately vulnerable).
    kind: str = "historical"
    #: A local source tree, relative to the manifest. Empty when fetched.
    source: str = ""
    #: For a fetched case: the repository and the pinned commit.
    repo: str = ""
    commit: str = ""
    #: Paths to materialise from the repository (sparse checkout).
    paths: tuple[str, ...] = ()
    #: The subdirectory of the fetched tree the analyser should scan.
    subdir: str = ""
    protocol: bool = False
    max_depth: int = DEFAULT_DEPTH
    budget: int = DEFAULT_BUDGET
    #: Contract names a witness must name to count as this case's own.
    expect_contracts: tuple[str, ...] = ()
    #: The function the incident was about. When the pinned source does not
    #: define it, the case is ``INVALID_SOURCE`` rather than an engine miss.
    expect_function: str = ""
    impact: str = ""
    reference: str = ""
    notes: str = ""
    #: ``True`` for a patched twin: the correct outcome is NO_VIOLATION.
    expect_safe: bool = False
    #: A declared initial deployment state merged on every reset (the pipeline's
    #: ``seed``). An explicit assumption about a configured deployment, never a
    #: guessed value. Empty means the model's own zero state.
    setup: dict = field(default_factory=dict)
    #: A caller-declared invariant against a named state path, so a case can
    #: assert a property the model does not derive on its own. ``{"id", "balances",
    #: "supply"}``: every ``balances[*].balance`` must sum to ``supply``.
    invariant: dict = field(default_factory=dict)
    #: A real patched twin: a list of ``{"file", "find", "replace"}`` edits applied
    #: to a copy of the source. The same search runs on the copy; a witness there
    #: means the "fix" did not fix anything and the case is not a hit.
    control_patch: tuple[dict, ...] = ()
    #: Wall-clock cap in seconds for this case's pipeline run (0 = none). A large
    #: historical contract that cannot be certified in a reasonable time reports
    #: INCOMPLETE, never a hang and never a clean result.
    time_budget: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "title": self.title, "class": self.klass,
            "contract": self.contract, "kind": self.kind, "source": self.source,
            "repo": self.repo, "commit": self.commit, "paths": list(self.paths),
            "subdir": self.subdir, "protocol": self.protocol,
            "max_depth": self.max_depth, "budget": self.budget,
            "expect_contracts": list(self.expect_contracts), "impact": self.impact,
            "reference": self.reference, "notes": self.notes,
            "expect_safe": self.expect_safe,
            "expect_function": self.expect_function,
            "setup": self.setup, "invariant": self.invariant,
            "control_patch": list(self.control_patch),
            "time_budget": self.time_budget,
        }


def _as_tuple(value: Any) -> tuple[str, ...]:
    if not value:
        return ()
    if isinstance(value, str):
        return (value,)
    return tuple(str(v) for v in value)


def load_manifest(path: str | Path) -> list[Case]:
    """Load and validate a case manifest.

    Validation is strict on purpose: a case with no source, no pinned commit and
    no contract is a typo that would otherwise report a silent ``ERROR`` on every
    run and drag the score down without telling anyone why.
    """
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    cases: list[Case] = []
    seen: set[str] = set()
    for raw in data.get("cases", []):
        case = Case(
            id=str(raw["id"]),
            title=str(raw.get("title", raw["id"])),
            klass=str(raw.get("class", "unknown")),
            contract=str(raw.get("contract", "")),
            kind=str(raw.get("kind", "historical")),
            source=str(raw.get("source", "")),
            repo=str(raw.get("repo", "")),
            commit=str(raw.get("commit", "")),
            paths=_as_tuple(raw.get("paths")),
            subdir=str(raw.get("subdir", "")),
            protocol=bool(raw.get("protocol", False)),
            max_depth=int(raw.get("max_depth", DEFAULT_DEPTH)),
            budget=int(raw.get("budget", DEFAULT_BUDGET)),
            expect_contracts=_as_tuple(raw.get("expect_contracts")),
            expect_function=str(raw.get("expect_function", "")),
            impact=str(raw.get("impact", "")),
            reference=str(raw.get("reference", "")),
            notes=str(raw.get("notes", "")),
            expect_safe=bool(raw.get("expect_safe", False)),
            setup=dict(raw.get("setup") or {}),
            invariant=dict(raw.get("invariant") or {}),
            control_patch=tuple(dict(p) for p in (raw.get("control_patch") or ())),
            time_budget=float(raw.get("time_budget", 0.0)),
        )
        if case.id in seen:
            raise ValueError(f"duplicate case id {case.id!r}")
        seen.add(case.id)
        if not case.source and not (case.repo and case.commit):
            raise ValueError(f"case {case.id!r} has neither a source tree nor a pinned commit")
        if not case.contract:
            raise ValueError(f"case {case.id!r} names no contract")
        cases.append(case)
    return cases


@dataclass
class CaseResult:
    """The pipeline's verdict on one case, reduced to a scorecard row."""

    case: Case
    outcome: Outcome
    status: str = ""
    invariant_id: str = ""
    steps: int = 0
    seconds: float = 0.0
    reason: str = ""
    #: ``complete_to_depth`` from the certifier, when one ran.
    complete_to_depth: int = 0
    sequences_tested: int = 0
    truncated_reason: str = ""
    model_complete: bool = False
    #: The patched twin's own pipeline status, when the case declares a control.
    control_status: str = ""
    #: Did the same search reproduce the violation on the patched source?
    control_reproduced: Optional[bool] = None
    #: Did the patched source come back NO_VIOLATION (certified clean)?
    control_clean: Optional[bool] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.case.id, "title": self.case.title, "class": self.case.klass,
            "kind": self.case.kind, "contract": self.case.contract,
            # A reader of the artifact must be able to tell a control from a
            # vulnerable case without re-reading the manifest: a "hit" on a
            # patched twin means something different from a hit on a target.
            "expect_safe": self.case.expect_safe,
            "outcome": self.outcome.value, "status": self.status,
            "invariant_id": self.invariant_id, "steps": self.steps,
            "seconds": round(self.seconds, 1), "reason": self.reason,
            "complete_to_depth": self.complete_to_depth,
            "sequences_tested": self.sequences_tested,
            "truncated_reason": self.truncated_reason,
            "model_complete": self.model_complete,
            "control_status": self.control_status,
            "control_reproduced": self.control_reproduced,
            "control_clean": self.control_clean,
        }


#: Invariant-id prefixes that name a family, not a contract. A single-contract
#: run derives ``authorization:creator`` (no contract prefix); the run was scoped
#: to one contract, so the family id belongs to the case's own contract.
_INVARIANT_FAMILIES = frozenset({
    "authorization", "conservation", "solvency", "bounded", "overflow",
    "supply-authorization", "outflow", "invariant",
})


def _violated_contract(result: Any, case: Optional[Case] = None) -> str:
    """The contract the violated invariant is about.

    A protocol run prefixes the id with the contract (``EToken:euler-solvency``);
    a single-contract run does not (``authorization:creator``). For the latter,
    the family prefix is not a contract name, so the case's own contract is the
    honest answer -- the search was scoped to it.
    """
    inv = str(getattr(result, "invariant_id", "") or "")
    if not inv:
        return ""
    first = inv.split(":", 1)[0]
    if case is not None and first in _INVARIANT_FAMILIES:
        if case.contract:
            return case.contract
        if len(case.expect_contracts) == 1:
            return case.expect_contracts[0]
    return first


def classify(result: Any, case: Case) -> tuple[Outcome, str]:
    """Reduce a pipeline verdict to one outcome and the reason for it.

    The order matters: a short search is reported as short before it is reported
    as clean, because "we stopped looking" and "we looked and found nothing" are
    different facts and only one of them is evidence.
    """
    status = str(getattr(result, "status", "") or "")
    certificate = getattr(result, "certificate", None) or {}
    truncated = str(certificate.get("truncated_reason", "") or "")
    complete_to = int(certificate.get("complete_to_depth", 0) or 0)
    coverage = getattr(result, "model_coverage", None) or {}
    model_complete = bool(coverage.get("complete", True))

    if status in ("REPRODUCED", "VERIFIED"):
        violated = _violated_contract(result, case)
        expected = case.expect_contracts
        if case.expect_safe:
            return Outcome.FALSE_POSITIVE, (
                f"a patched twin reported {getattr(result, 'invariant_id', '')}; "
                "the fix should have made this a no-violation")
        if not expected or violated in expected:
            return Outcome.HIT, ""
        return Outcome.HIT_ELSEWHERE, (
            f"broke {getattr(result, 'invariant_id', '')!r}, not "
            f"{', '.join(expected)}")

    if status == "NO_VIOLATION":
        if truncated:
            return Outcome.BUDGET_EXHAUSTED, truncated
        if not model_complete:
            return Outcome.UNMODELLED, (
                "the search found nothing, but the model coverage is incomplete: "
                + str(coverage.get("reason") or "unmodelled statements"))
        if complete_to and complete_to < case.max_depth:
            return Outcome.BUDGET_EXHAUSTED, (
                f"complete only to depth {complete_to} of {case.max_depth}")
        if case.expect_safe:
            return Outcome.CONTROL_CLEAN, "the patched twin stayed clean"
        return Outcome.NO_VIOLATION, ""

    if status == "INCOMPLETE":
        reasons = "; ".join(str(r) for r in (getattr(result, "reasons", None) or []))
        if truncated or "budget" in reasons.lower() or "depth" in reasons.lower():
            return Outcome.BUDGET_EXHAUSTED, reasons or truncated
        return Outcome.UNMODELLED, reasons or "the pipeline could not build a model"

    return Outcome.ERROR, "; ".join(
        str(r) for r in (getattr(result, "reasons", None) or [])) or status


@dataclass
class Scorecard:
    """Every case's outcome, with the counts a report quotes."""

    results: list[CaseResult] = field(default_factory=list)

    def count(self, outcome: Outcome, kind: Optional[str] = None) -> int:
        return sum(1 for r in self.results
                   if r.outcome is outcome and (kind is None or r.case.kind == kind))

    def total(self, kind: Optional[str] = None) -> int:
        return sum(1 for r in self.results if kind is None or r.case.kind == kind)

    @property
    def hits(self) -> int:
        return self.count(Outcome.HIT)

    @property
    def invalid(self) -> int:
        return self.count(Outcome.INVALID_SOURCE)

    @property
    def valid_total(self) -> int:
        """Cases whose pinned source actually contains the incident."""
        return self.total() - self.invalid

    @property
    def vulnerable_total(self) -> int:
        """Valid cases that are supposed to be reproduced."""
        return self.valid_total - self.control_total

    @property
    def control_total(self) -> int:
        return sum(1 for r in self.results
                   if r.case.expect_safe and r.outcome is not Outcome.INVALID_SOURCE)

    @property
    def controls_clean(self) -> int:
        return self.count(Outcome.CONTROL_CLEAN)

    @property
    def false_positives(self) -> int:
        return self.count(Outcome.FALSE_POSITIVE)

    @property
    def recall(self) -> float:
        return self.hits / self.vulnerable_total if self.vulnerable_total else 0.0

    def by_class(self) -> dict[str, dict[str, int]]:
        out: dict[str, dict[str, int]] = {}
        for r in self.results:
            row = out.setdefault(r.case.klass, {"cases": 0, "hits": 0})
            row["cases"] += 1
            row["hits"] += 1 if r.outcome is Outcome.HIT else 0
        return out

    def by_kind(self) -> dict[str, dict[str, int]]:
        """Historical and training cases, counted separately.

        A bug found in Damn Vulnerable DeFi is not evidence of generalisation, so
        one blended recall number must never be the only thing a reader sees.
        """
        out: dict[str, dict[str, int]] = {}
        for r in self.results:
            if r.case.expect_safe:
                continue
            row = out.setdefault(r.case.kind, {"vulnerable": 0, "hits": 0})
            row["vulnerable"] += 1
            row["hits"] += 1 if r.outcome is Outcome.HIT else 0
        return out

    def to_dict(self) -> dict[str, Any]:
        return {
            "cases": self.total(),
            "valid_cases": self.valid_total,
            "invalid_cases": self.invalid,
            "hits": self.hits,
            "vulnerable_cases": self.vulnerable_total,
            "control_cases": self.control_total,
            "controls_clean": self.controls_clean,
            "false_positives": self.false_positives,
            "recall": round(self.recall, 4),
            "by_outcome": {o.value: self.count(o) for o in Outcome},
            "by_class": self.by_class(),
            "by_kind": self.by_kind(),
            "results": [r.to_dict() for r in self.results],
        }


def _dotted(state: Any, path: str) -> Any:
    current = state
    for part in path.split("."):
        if not isinstance(current, dict):
            return None
        current = current.get(part)
    return current


def _sum_balances(mapping: dict) -> int:
    total = 0
    for entry in mapping.values():
        if isinstance(entry, dict):
            balance = entry.get("balance", 0)
        else:
            balance = entry
        if isinstance(balance, int) and not isinstance(balance, bool):
            total += balance
    return total


def case_invariants(case: "Case") -> tuple:
    """Build the caller-declared invariants a manifest case names.

    The only shape a manifest can express is a conservation property over named
    state paths: ``{"id", "balances", "supply"}`` asserts that every
    ``balances[*].balance`` sums to ``supply``. A path the state does not carry
    in the declared shape is **unevaluable** (``None``), never "holding": the
    invariant the Euler case declares is written for a hand-built target, and
    reading its absent path as satisfied is what made a source model report
    NO_VIOLATION over a claim it never tested.
    """
    if not case.invariant:
        return ()
    from ..invariants.engine import InvariantSpec

    spec = case.invariant
    inv_id = str(spec.get("id", "conservation"))
    # Prefix with the contract, as every derived invariant is, so the witness
    # names the contract it is about and a scorecard can attribute the hit.
    if ":" not in inv_id:
        inv_id = f"{case.contract}:{inv_id}"
    balances_path = str(spec.get("balances", ""))
    supply_path = str(spec.get("supply", ""))
    if not balances_path or not supply_path:
        raise ValueError(
            f"case {case.id!r} declares an invariant without balances/supply paths")

    def _lookup(state: Any, path: str) -> Any:
        value = _dotted(state, path)
        if value is None and case.contract and isinstance(state, dict):
            # A composed model namespaces its state per contract, and the
            # manifest writes the path inside the contract.
            value = _dotted(state.get(case.contract, {}), path)
        return value

    def _conserved(state: Any) -> Optional[bool]:
        balances = _lookup(state, balances_path)
        supply = _lookup(state, supply_path)
        if not isinstance(balances, dict) or not isinstance(supply, int):
            # Unevaluable, not satisfied. A model whose state does not carry the
            # declared shape cannot break this claim, so a clean search over it
            # proves nothing about the claim the caller asked for.
            return None
        return _sum_balances(balances) == supply

    return (InvariantSpec(
        inv_id, f"sum of {balances_path}[*].balance must equal {supply_path}",
        _conserved, requires=(balances_path, supply_path)),)
