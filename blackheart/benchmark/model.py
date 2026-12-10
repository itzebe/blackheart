"""Model-level historical scorecard.

The source-level benchmark in :mod:`blackheart.benchmark` measures whether the
engine reproduces a pinned *incident's source*. This scorecard measures a
different, complementary claim: whether the bounded-exhaustive certifier proves
the violation on each of the repository's **modelled** historical vulnerability
classes (The DAO, Parity, Cream, ERC-4626 inflation, ...) and leaves the paired
patched control clean.

The two are reported separately on purpose. A modelled class is a faithful
reconstruction of the *class*, not of the incident's deployed bytecode; counting
it as an incident reproduction would be the same laundering the doctrine forbids
for training fixtures. What it does prove is real: the engine finds the bug it
claims to model, on every case that has a model, with no false positive on the
control. A reference case with no model is excluded from the denominator, never
counted as a pass.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, cast

from ..discovery.certify import certify_exhaustive
from ..discovery.corpus import modelled_cases


@dataclass(frozen=True)
class ModelCaseResult:
    case_id: str
    title: str
    protocol: str
    root_cause: str
    invariant_id: str
    vulnerable_proven: bool
    patched_proven: bool
    reproducible: bool = False
    witness_length: int = 0
    sol_repro: str = ""

    @property
    def outcome(self) -> str:
        if self.patched_proven:
            return "FALSE_POSITIVE"
        return "HIT" if self.vulnerable_proven else "MISS"

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "title": self.title,
            "protocol": self.protocol,
            "root_cause": self.root_cause,
            "invariant": self.invariant_id,
            "outcome": self.outcome,
            "vulnerable_proven": self.vulnerable_proven,
            "patched_proven": self.patched_proven,
            "reproducible": self.reproducible,
            "witness_length": self.witness_length,
            "sol_repro": self.sol_repro,
        }


@dataclass
class ModelScorecard:
    results: list[ModelCaseResult] = field(default_factory=list)
    max_depth: int = 4

    @property
    def valid_cases(self) -> int:
        return len(self.results)

    @property
    def hits(self) -> int:
        return sum(1 for r in self.results if r.outcome == "HIT")

    @property
    def misses(self) -> int:
        return sum(1 for r in self.results if r.outcome == "MISS")

    @property
    def false_positives(self) -> int:
        return sum(1 for r in self.results if r.outcome == "FALSE_POSITIVE")

    @property
    def recall(self) -> float:
        return self.hits / self.valid_cases if self.valid_cases else 0.0

    @property
    def meets_target(self) -> bool:
        """At least ten valid cases, and no case credited by a broken control."""
        return (self.valid_cases >= 10
                and self.false_positives == 0
                and self.recall >= 0.8)

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_depth": self.max_depth,
            "valid_cases": self.valid_cases,
            "hits": self.hits,
            "misses": self.misses,
            "false_positives": self.false_positives,
            "recall": round(self.recall, 4),
            "meets_target": self.meets_target,
            "results": [r.to_dict() for r in self.results],
        }

    def render(self) -> str:
        lines = [
            f"model-level historical scorecard: {self.hits}/{self.valid_cases} "
            f"modelled cases proven at depth {self.max_depth} "
            f"({self.recall:.0%}), {self.false_positives} false positive(s) on the "
            f"patched controls"
        ]
        for result in self.results:
            mark = {"HIT": "HIT ", "MISS": "MISS", "FALSE_POSITIVE": "FP  "}[result.outcome]
            evidence = (f"witness={result.witness_length} "
                        f"{'reproduced' if result.reproducible else 'not-reproduced'}")
            if result.sol_repro:
                evidence += f", {result.sol_repro}"
            lines.append(f"  [{mark}] {result.case_id:24} {result.root_cause:22} "
                         f"{result.invariant_id:24} {evidence}")
        lines.append(
            f"MODEL BENCHMARK: {'PASS' if self.meets_target else 'FAIL'} "
            f"({self.valid_cases} valid cases, target >=10; recall {self.recall:.0%}, "
            f"target >=80%; false positives {self.false_positives})"
        )
        return "\n".join(lines)


def run_model_benchmark(*, max_depth: int = 4,
                        only: Iterable[str] | None = None) -> ModelScorecard:
    """Certify every modelled historical case and its paired patched control.

    A case is a ``HIT`` only when the vulnerable model is proven **and** the
    patched control is not. A proven control is a ``FALSE_POSITIVE``: the
    engine cannot tell the bug from its fix, so the case is not credited.
    """
    wanted = set(only or ())
    results: list[ModelCaseResult] = []
    for case in modelled_cases():
        if wanted and case.case_id not in wanted:
            continue
        if case.vulnerable is None or case.patched is None:
            continue
        vulnerable = certify_exhaustive(cast(Any, case.vulnerable()), max_depth=max_depth)
        patched = certify_exhaustive(cast(Any, case.patched()), max_depth=max_depth)
        results.append(ModelCaseResult(
            case_id=case.case_id,
            title=case.title,
            protocol=case.protocol,
            root_cause=case.root_cause,
            invariant_id=vulnerable.invariant_id,
            vulnerable_proven=vulnerable.proven,
            patched_proven=patched.proven,
            reproducible=vulnerable.reproducible,
            witness_length=len(vulnerable.witness),
            sol_repro=getattr(case, "sol_repro", ""),
        ))
    return ModelScorecard(results=results, max_depth=max_depth)
