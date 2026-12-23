"""AEDE benchmark -- the cross-language discovery suite with negative controls.

Every case is a real codebase with known ground truth, executed by the actual
research loop (``run_aede``); nothing here is mocked. ``BROKEN`` fixtures are
deliberately vulnerable; ``CLEAN`` fixtures are the guarded twins, and a ``CLEAN``
fixture that reads ``FALSIFIED`` is counted as a **false positive** -- the one
number that must be zero.

The metrics are the mission's: detection (each class found), false positives (the
negative controls), reproduction (the witness is a real, replayable sequence),
coverage (the model denominator), and hypothesis diversity (the distinct levers
and families that fired). A ``BLIND`` fixture is a coverage gap, never a pass.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

from . import FALSIFIED, run_aede

# (path, contract, expected) -- the fixtures ship in the repository.
CASES: list[tuple[str, str, str]] = [
    ("tests/fixtures/algebraic_linear/VulnerableSplit.sol", "VulnerableSplit", "BROKEN"),
    ("tests/fixtures/algebraic_linear/GuardedSplit.sol", "GuardedSplit", "CLEAN"),
    ("tests/fixtures/algebraic_product/VulnerablePool.sol", "VulnerablePool", "BROKEN"),
    ("tests/fixtures/algebraic_product/GuardedPool.sol", "GuardedPool", "CLEAN"),
    ("tests/fixtures/algebraic_cross/VulnerableCross.sol", "VulnerableCross", "BROKEN"),
    ("tests/fixtures/algebraic_triple/VulnerableTriple.sol", "VulnerableTriple", "BROKEN"),
    ("tests/fixtures/algebraic_weighted/VulnerableWeighted.sol", "VulnerableWeighted",
     "BROKEN"),
    ("tests/fixtures/algebraic_weighted/GuardedWeighted.sol", "GuardedWeighted", "CLEAN"),
    ("tests/fixtures/aede_python/vulnerable_token.py", "", "BROKEN"),
    ("tests/fixtures/aede_python/guarded_token.py", "", "CLEAN"),
    ("tests/fixtures/aede_js/vulnerable_token.js", "", "BROKEN"),
    ("tests/fixtures/aede_js/guarded_token.js", "", "CLEAN"),
    # the ledger families (Java/C#/PHP/Ruby): an (un)guarded mint over a balances map
    ("tests/fixtures/aede_ledger/vulnerable.java", "", "BROKEN"),
    ("tests/fixtures/aede_ledger/guarded.java", "", "CLEAN"),
    ("tests/fixtures/aede_ledger/vulnerable.cs", "", "BROKEN"),
    ("tests/fixtures/aede_ledger/guarded.cs", "", "CLEAN"),
    ("tests/fixtures/aede_ledger/vulnerable.php", "", "BROKEN"),
    ("tests/fixtures/aede_ledger/guarded.php", "", "CLEAN"),
    ("tests/fixtures/aede_ledger/vulnerable.rb", "", "BROKEN"),
]


@dataclass
class BenchRow:
    case: str
    expected: str
    language: str
    verdict: str
    detected: bool
    false_positive: bool
    experiments: int
    diversity: int
    coverage_fraction: float | None
    ms: int

    def to_dict(self) -> dict:
        return self.__dict__.copy()


@dataclass
class BenchReport:
    rows: list[BenchRow] = field(default_factory=list)

    @property
    def broken(self) -> list[BenchRow]:
        return [r for r in self.rows if r.expected == "BROKEN"]

    @property
    def clean(self) -> list[BenchRow]:
        return [r for r in self.rows if r.expected == "CLEAN"]

    @property
    def detected(self) -> int:
        return sum(1 for r in self.broken if r.detected)

    @property
    def false_positives(self) -> int:
        return sum(1 for r in self.clean if r.false_positive)

    @property
    def negative_controls_clean(self) -> int:
        return sum(1 for r in self.clean if not r.false_positive)

    @property
    def languages(self) -> list[str]:
        return sorted({r.language for r in self.rows if r.language})

    def to_dict(self) -> dict:
        n_brk, n_cln = len(self.broken), len(self.clean)
        det = self.detected
        return {
            "rows": [r.to_dict() for r in self.rows],
            "languages": self.languages,
            "broken": n_brk, "detected": det,
            "detection_rate": det / n_brk if n_brk else None,
            "negative_controls": n_cln,
            "negative_controls_clean": self.negative_controls_clean,
            "false_positives": self.false_positives,
            "diversity_mean": (
                sum(r.diversity for r in self.rows) / len(self.rows)
                if self.rows else 0.0),
        }

    def render(self) -> str:
        d = self.to_dict()
        rate = d["detection_rate"]
        rate_s = f"{rate:.0%}" if rate is not None else "n/a"
        lines = [f"aede bench -- {d['broken']} vulnerable, {d['negative_controls']} "
                 f"negative controls across {', '.join(self.languages) or 'none'}",
                 f"  detection {d['detected']}/{d['broken']} ({rate_s}) | "
                 f"negative controls clean {d['negative_controls_clean']}/"
                 f"{d['negative_controls']} | false positives {d['false_positives']} | "
                 f"mean diversity {d['diversity_mean']:.1f}"]
        for row in self.rows:
            mark = ("FOUND" if row.detected else
                    "FALSE-POSITIVE" if row.false_positive else
                    "clean" if row.expected == "CLEAN" else "MISSED")
            lines.append(f"  [{mark:>14}] {row.language:11} {row.case} -> {row.verdict}"
                         f" ({row.experiments} exp, {row.ms} ms)")
        lines.append("  a benchmark of the model, not the target; a false positive is "
                     "the failure that must be zero")
        return "\n".join(lines)


def bench_aede(cases: list[tuple[str, str, str]] | None = None, *, depth: int = 3,
               budget: int = 100_000) -> BenchReport:
    """Run the loop over every case and score it against the ground truth."""
    report = BenchReport()
    for path, contract, expected in (cases or CASES):
        start = time.perf_counter()
        try:
            result = run_aede(path, contract=contract, depth=depth, budget=budget,
                              refine=False)
            verdict = result.verdict
            language = result.language or "?"
            experiments = len(result.experiments)
            diversity = result.diversity
            coverage = result.coverage_fraction
        except Exception as exc:  # noqa: BLE001 -- a crash is a BLIND gap, not a pass
            verdict = f"ERROR:{type(exc).__name__}"
            language, experiments, diversity, coverage = "?", 0, 0, None
        ms = int((time.perf_counter() - start) * 1000)
        found = verdict == FALSIFIED
        report.rows.append(BenchRow(
            case=path, expected=expected, language=language, verdict=verdict,
            detected=found and expected == "BROKEN",
            false_positive=found and expected == "CLEAN",
            experiments=experiments, diversity=diversity,
            coverage_fraction=coverage, ms=ms))
    return report


__all__ = ["BenchRow", "BenchReport", "bench_aede", "CASES"]
