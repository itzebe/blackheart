"""The forgotten-path & assumption-breaking benchmark.

The mission is explicit that a capability claimed without measurement is not a
capability. This module measures it, honestly and adversarially to our own claim:

  * **Baseline** -- the existing pipeline (model-guided explorer + random fuzzer)
    on the *clean* target, with no environment mutation. This is the engine the
    layer is added to; it is given the same budget.
  * **Enhanced** -- the same engines, plus the assumption layer: derive the
    assumptions, plan the mutations, run each under the mutated environment, judge
    the differential, verify with a discriminating control.

Both run the same fixtures and the same invariants. What is measured per fixture
pair:

  1. detected by the baseline (on the clean target),
  2. additionally detected by the enhanced engine,
  3. novel assumptions generated (and how many were testable),
  4. hypotheses reproduced under a mutation,
  5. false positives (a *vulnerable* fixture reported clean is a miss; a *guarded*
     control reported broken is a false positive; the harmless decoy reported as a
     candidate lead is an over-report),
  6. minimal exploit length,
  7. multi-condition (combined) discoveries,
  8. independent verification successes,
  9. cost (sequences tried),
 10. missed by both.

The seeded case is called out separately: its fixture description never names the
vulnerability, so the only way to detect it is to derive the token-semantics
assumption and apply the mutation. The benchmark reports whether the baseline can
find it at all -- it cannot, by construction -- and whether the enhanced engine
does.

Nothing here touches a network or a real system: every fixture is local and
in-memory.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Optional

from .discovery import ForgottenConfig, baseline_discover, discover
from .fixtures import FORGOTTEN_PAIRS, make_forgotten, guarded_name


# --------------------------------------------------------------------------- #
# Result records
# --------------------------------------------------------------------------- #

@dataclass
class CaseResult:
    case_id: str
    invariant: str
    description: str
    seeded: bool = False
    negative_control: bool = False
    # baseline (clean environment)
    baseline_found: list[str] = field(default_factory=list)
    baseline_detected: bool = False
    baseline_sequences: int = 0
    # enhanced
    enhanced_found: list[str] = field(default_factory=list)
    enhanced_detected: bool = False
    enhanced_verified: bool = False
    enhanced_sequences: int = 0
    enhanced_minimal_len: int = 0
    enhanced_combined: bool = False
    assumptions_total: int = 0
    assumptions_testable: int = 0
    assumptions_novel_categories: int = 0
    # guarded control (false-positive check)
    control_flagged: bool = False
    # the harmless decoy: a candidate lead here is an over-report
    over_reported: bool = False
    note: str = ""

    def to_dict(self) -> dict:
        return {
            "case_id": self.case_id,
            "invariant": self.invariant,
            "description": self.description,
            "seeded": self.seeded,
            "negative_control": self.negative_control,
            "baseline": {
                "found": list(self.baseline_found),
                "detected": self.baseline_detected,
                "sequences": self.baseline_sequences,
            },
            "enhanced": {
                "found": list(self.enhanced_found),
                "detected": self.enhanced_detected,
                "verified": self.enhanced_verified,
                "sequences": self.enhanced_sequences,
                "minimal_len": self.enhanced_minimal_len,
                "combined": self.enhanced_combined,
                "assumptions_total": self.assumptions_total,
                "assumptions_testable": self.assumptions_testable,
                "assumptions_novel_categories": self.assumptions_novel_categories,
            },
            "control_flagged": self.control_flagged,
            "over_reported": self.over_reported,
            "note": self.note,
        }


@dataclass
class BenchmarkReport:
    cases: list[CaseResult] = field(default_factory=list)
    config: Optional[ForgottenConfig] = None

    # -- aggregates ------------------------------------------------------ #

    def _real(self) -> list[CaseResult]:
        """The positive fixtures: a real bug that *should* be found."""
        return [c for c in self.cases if not c.negative_control]

    def summary(self) -> dict:
        real = self._real()
        return {
            "fixtures": len(self.cases),
            "positive_fixtures": len(real),
            "baseline_detected": sum(1 for c in real if c.baseline_detected),
            "enhanced_detected": sum(1 for c in real if c.enhanced_detected),
            "additional_detected": sum(1 for c in real
                                       if c.enhanced_detected and not c.baseline_detected),
            "enhanced_verified": sum(1 for c in real if c.enhanced_verified),
            "missed_by_both": sum(1 for c in real
                                  if not c.baseline_detected and not c.enhanced_detected),
            "seeded_detected": sum(1 for c in self.cases if c.seeded and c.enhanced_detected),
            "seeded_baseline_detected": sum(1 for c in self.cases
                                            if c.seeded and c.baseline_detected),
            "false_positives": sum(1 for c in self.cases if c.control_flagged),
            "over_reports": sum(1 for c in self.cases if c.over_reported),
            "combined_discoveries": sum(1 for c in real if c.enhanced_combined),
            "assumptions_generated": sum(c.assumptions_total for c in self.cases),
            "assumptions_testable": sum(c.assumptions_testable for c in self.cases),
            "baseline_sequences": sum(c.baseline_sequences for c in self.cases),
            "enhanced_sequences": sum(c.enhanced_sequences for c in self.cases),
        }

    def verdict_line(self) -> str:
        s = self.summary()
        if s["positive_fixtures"] == 0:
            return "NO POSITIVE FIXTURES: the benchmark measures nothing."
        return (
            f"baseline detected {s['baseline_detected']}/{s['positive_fixtures']}, "
            f"enhanced detected {s['enhanced_detected']}/{s['positive_fixtures']} "
            f"(+{s['additional_detected']} additional), "
            f"{s['enhanced_verified']} independently verified, "
            f"{s['false_positives']} false positive(s), "
            f"{s['over_reports']} over-report(s), "
            f"{s['missed_by_both']} missed by both. "
            f"Seeded assumption-break: baseline {s['seeded_baseline_detected']}/1, "
            f"enhanced {s['seeded_detected']}/1. Controlled local fixtures only."
        )

    def to_dict(self) -> dict:
        return {
            "config": self.config.to_dict() if self.config else None,
            "summary": self.summary(),
            "verdict": self.verdict_line(),
            "cases": [c.to_dict() for c in self.cases],
        }


# --------------------------------------------------------------------------- #
# One case
# --------------------------------------------------------------------------- #

def _min_len(verified: list[dict]) -> int:
    lens = [len(v.get("sequence", [])) for v in verified if v.get("sequence")]
    return min(lens) if lens else 0


def _run_case(vuln_name: str, guarded: str, invariant: str, description: str,
              seeded: bool, cfg: ForgottenConfig) -> tuple[CaseResult, Optional[CaseResult]]:
    negative_control = "NEGATIVE CONTROL" in description
    case = CaseResult(case_id=vuln_name, invariant=invariant, description=description,
                      seeded=seeded, negative_control=negative_control)

    vuln = make_forgotten(vuln_name)
    base = baseline_discover(vuln, config=cfg)
    case.baseline_found = base["found"]
    case.baseline_detected = invariant in base["found"]
    case.baseline_sequences = base["sequences_tried"]

    ccfg = ForgottenConfig(**{**cfg.__dict__, "control_factory": lambda g=guarded: make_forgotten(g)})
    rep = discover(vuln, config=ccfg,
                   target_factory=lambda n=vuln_name: make_forgotten(n))
    case.assumptions_total = len(rep.registry) if rep.registry else 0
    case.assumptions_testable = len(rep.registry.testable()) if rep.registry else 0
    if rep.registry:
        case.assumptions_novel_categories = len(
            [c for c in rep.registry.coverage()["categories_investigated"]])
    verified = rep.verified()
    found = sorted({v["invariant_id"] for v in verified}
                   | {a["invariant_id"] for a in rep.candidates()})
    case.enhanced_found = found
    case.enhanced_detected = invariant in found
    case.enhanced_verified = any(v["invariant_id"] == invariant for v in verified)
    case.enhanced_sequences = sum(e.sequences_tried for e in rep.experiments)
    case.enhanced_minimal_len = _min_len([v for v in verified if v["invariant_id"] == invariant])
    case.enhanced_combined = any(e.category == "combination" and invariant in e.new_violations
                                 for e in rep.experiments)
    if negative_control:
        # A decoy must never be reported as a candidate lead or a break.
        case.over_reported = bool(rep.candidates()) or bool(rep.verified())

    # Guarded control: the same enhanced run must NOT flag the invariant.
    ctrl = make_forgotten(guarded)
    ctrl_cfg = ForgottenConfig(**{**cfg.__dict__, "control_factory": None})
    ctrl_rep = discover(ctrl, config=ctrl_cfg,
                        target_factory=lambda g=guarded: make_forgotten(g))
    ctrl_verified = {v["invariant_id"] for v in ctrl_rep.verified()}
    ctrl_cand = {a["invariant_id"] for a in ctrl_rep.candidates()}
    case.control_flagged = invariant in (ctrl_verified | ctrl_cand)

    if not case.enhanced_detected and not negative_control:
        case.note = "missed by the enhanced engine"
    return case, None


def run_benchmark(*, config: Optional[ForgottenConfig] = None,
                  seed: int = 0, sequences: int = 400) -> BenchmarkReport:
    """Run every fixture pair through the baseline and the enhanced engine."""
    cfg = config or ForgottenConfig(seed=seed, sequences=sequences)
    # The benchmark runs only against controlled local fixtures, which are declared
    # authorized by construction: the scope facts are stated, not assumed.
    cfg = ForgottenConfig(**{**cfg.__dict__, "in_scope": True,
                             "authorization_gate_passed": True,
                             "scope_reference": cfg.scope_reference
                             or "controlled local fixtures"})
    report = BenchmarkReport(config=cfg)
    for vuln, guarded, invariant, description, seeded in FORGOTTEN_PAIRS:
        case, _ = _run_case(vuln, guarded, invariant, description, seeded, cfg)
        report.cases.append(case)
    return report
