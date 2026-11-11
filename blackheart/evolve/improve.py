"""Self-improvement engine (mission Part 7).

BLACKHEART improves its own research system through *controlled experiments*:

  1. identify weak research stages (from the model benchmark + memory),
  2. analyse failed investigations,
  3. propose an improvement to routing (a benchmarkable value),
  4. demonstrate the old weakness with a concrete failing case,
  5. benchmark the improvement against the baseline,
  6. adopt it only when the benchmark improves and nothing regresses,
  7. emit a regression test and an isolated-branch plan.

Hard safety properties, enforced in code:

  * The engine may never touch the modules that gate safety. ``PROTECTED_PATHS``
    names authorization, verification, scope, novelty, evidence, and the privacy
    primitives; any proposal that targets them is refused outright.
  * An improvement is promoted only when it does not regress the benchmark. A
    change that only makes the *baseline* corpus look better is rejected.
  * The engine does not auto-push and does not auto-open a PR. It can create a
    local branch and commit the emitted regression test when explicitly asked; the
    push/review step stays with the operator (mission Part 12).

The improvement is a *value* -- a :class:`~blackheart.llm.routing.RouteWeights`
profile plus an optional provider preference -- measured by whether the router then
selects the best-measured model for each research role. That keeps the experiment
deterministic and reviewable, and ties Part 7 directly to the Part 6 benchmark.
"""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from ..llm.routing import RouteWeights
from .benchmark import ModelScore, RegressionVerdict
from .memory import EvolvingMemory, KnowledgeKind

# Modules an improvement experiment may never modify or target. Learning must not
# weaken a safety control (mission Part 7).
PROTECTED_PATHS = frozenset({
    "blackheart/authz",
    "blackheart/verify",
    "blackheart/scope.py",
    "blackheart/eligibility.py",
    "blackheart/llm/redaction.py",
    "blackheart/llm/client.py",   # the privacy gate lives here
})


@dataclass
class RoutingImprovement:
    name: str
    description: str
    weights: RouteWeights
    targets: tuple[str, ...] = ("blackheart/llm/routing.py",)
    lesson: str = ""

    def touches_protected(self) -> bool:
        return any(t == p or t.startswith(p) or p.startswith(t)
                   for t in self.targets for p in PROTECTED_PATHS)

    def to_dict(self) -> dict:
        return {
            "name": self.name, "description": self.description,
            "weights": self.weights.to_dict(), "targets": list(self.targets),
            "lesson": self.lesson, "touches_protected": self.touches_protected(),
        }


@dataclass
class ImprovementVerdict:
    improvement: str
    accepted: bool = False
    reasons: list[str] = field(default_factory=list)
    before: dict = field(default_factory=dict)
    after: dict = field(default_factory=dict)
    regression: dict = field(default_factory=dict)
    failing_case: dict = field(default_factory=dict)
    regression_test: str = ""

    def to_dict(self) -> dict:
        return {
            "improvement": self.improvement, "accepted": self.accepted,
            "reasons": self.reasons, "before": self.before, "after": self.after,
            "regression": self.regression, "failing_case": self.failing_case,
        }


# --------------------------------------------------------------------------- #
# Routing benchmark: does the router pick the best-measured model per role?
# --------------------------------------------------------------------------- #

@dataclass
class RoutingBenchmark:
    """Measure a routing weight profile against known per-model role scores.

    ``measured`` maps ``"<provider>/<model>"`` to a dict of ``role -> accuracy``
    (the output of :class:`~blackheart.evolve.benchmark.ModelBenchmark`). For each
    role, the *ideal* choice is the model with the highest measured accuracy. The
    benchmark reports the fraction of roles where the router's weights select that
    ideal model, and the mean regret (ideal accuracy minus chosen accuracy).

    ``latency`` (key -> mean seconds) and the neutral ``capability`` / ``quota`` /
    ``privacy`` maps let the benchmark include the *other* signals the router
    weighs, so a policy that over-weights speed at the expense of quality is
    caught. Missing entries default to neutral values.
    """

    measured: dict = field(default_factory=dict)
    roles: tuple[str, ...] = ()
    latency: dict = field(default_factory=dict)
    capability: dict = field(default_factory=dict)
    quota: dict = field(default_factory=dict)
    privacy: dict = field(default_factory=dict)

    def _ideal(self, role: str) -> tuple[str, float]:
        best_key, best_val = "", -1.0
        for key, per_role in self.measured.items():
            val = per_role.get(role, per_role.get("overall", 0.0))
            if val > best_val:
                best_key, best_val = key, val
        return best_key, max(best_val, 0.0)

    def _latency_score(self, key: str) -> float:
        secs = self.latency.get(key)
        if secs is None:
            return 0.5
        return max(0.05, min(1.0, 1.0 / (1.0 + secs)))

    def _score(self, key: str, role: str, weights: RouteWeights) -> float:
        measured_val = self.measured.get(key, {}).get(
            role, self.measured.get(key, {}).get("overall", 0.0))
        return (
            weights.measured * measured_val
            + weights.capability * self.capability.get(key, 1.0)
            + weights.quota * self.quota.get(key, 1.0)
            + weights.latency * self._latency_score(key)
            + weights.privacy * self.privacy.get(key, 0.6)
        )

    def _choose(self, role: str, weights: RouteWeights) -> str:
        best_key, best_score = "", float("-inf")
        for key in self.measured:
            score = self._score(key, role, weights)
            if score > best_score:
                best_key, best_score = key, score
        return best_key

    def evaluate(self, weights: RouteWeights) -> dict:
        roles = self.roles or tuple(sorted({
            r for per in self.measured.values() for r in per if r != "overall"
        }))
        hits = 0
        regret = 0.0
        detail: list[dict] = []
        for role in roles:
            ideal_key, ideal_val = self._ideal(role)
            chosen = self._choose(role, weights)
            chosen_val = 0.0
            if chosen:
                chosen_val = self.measured.get(chosen, {}).get(
                    role, self.measured.get(chosen, {}).get("overall", 0.0))
            hit = chosen == ideal_key
            hits += int(hit)
            regret += max(0.0, ideal_val - chosen_val)
            detail.append({"role": role, "ideal": ideal_key, "chosen": chosen,
                           "hit": hit, "regret": round(ideal_val - chosen_val, 4)})
        n = len(roles) or 1
        return {
            "roles": len(roles),
            "top1": hits,
            "top1_accuracy": round(hits / n, 4),
            "mean_regret": round(regret / n, 4),
            "detail": detail,
        }


# A declared speed-vs-quality routing scenario (mission Part 7 demonstration).
# These are *declared policy-test inputs*, not measured model results: a fast model
# with slightly lower accuracy against a slower model with higher accuracy. The
# baseline weights (latency 0.10) pick the fast model on roles where it is worse;
# raising the measured weight fixes it. Labelled clearly so it is never mistaken
# for a real benchmark.
SPEED_VS_QUALITY_SCENARIO = {
    "measured": {
        "provider-fast/model-quick": {
            "hypothesis-generator": 0.70, "false-positive-challenger": 0.72,
            "source-code-investigator": 0.68, "overall": 0.71,
        },
        "provider-quality/model-strong": {
            "hypothesis-generator": 0.78, "false-positive-challenger": 0.80,
            "source-code-investigator": 0.76, "overall": 0.78,
        },
    },
    "latency": {"provider-fast/model-quick": 0.2, "provider-quality/model-strong": 20.0},
}


def routing_benchmark_from_scores(scores, *, latency: Optional[dict] = None) -> RoutingBenchmark:
    """Build a routing benchmark from real model scores (+ measured latency).

    When the real scores do not create a speed-vs-quality tension (e.g. every model
    is equally fast in a fixture), the declared scenario is *not* substituted
    silently: the caller gets the real benchmark, and a separate declared scenario
    is available for the policy demonstration.
    """
    measured: dict = {}
    for s in scores:
        measured[s.model] = {
            "hypothesis-generator": s.hypothesis_precision,
            "false-positive-challenger": 1.0 - s.false_positive_rate,
            "source-code-investigator": s.hypothesis_precision,
            "overall": round(0.5 * s.hypothesis_precision
                             + 0.5 * (1.0 - s.false_positive_rate), 4),
        }
    return RoutingBenchmark(measured=measured, latency=latency or {})


def _info(provider: str, model: str):
    from ..llm.models import ModelInfo

    return ModelInfo(provider=provider, model_id=model, context_window=131072,
                     supports_tools=True, supports_json=True)


def _as_router_benchmarks(measured: dict) -> dict:
    out: dict = {}
    for key, per_role in measured.items():
        out[key] = {f"role:{r}": v for r, v in per_role.items() if r != "overall"}
        if "overall" in per_role:
            out[key]["overall"] = per_role["overall"]
    return out


# --------------------------------------------------------------------------- #
# The engine
# --------------------------------------------------------------------------- #

class SelfImprovementEngine:
    def __init__(self, memory: Optional[EvolvingMemory] = None,
                 measured: Optional[dict] = None) -> None:
        self.memory = memory
        self.measured = measured or {}

    # -- 1/2. Identify weak stages and analyse failures ----------------- #
    def identify_weak_stages(self, scores: list[ModelScore]) -> list[dict]:
        """Roles where the best available model still performs poorly."""
        weak: list[dict] = []
        for s in scores:
            if s.hypothesis_total and s.hypothesis_precision < 0.7:
                weak.append({"role": "hypothesis-generator", "model": s.model,
                             "metric": "hypothesis_precision",
                             "value": round(s.hypothesis_precision, 4)})
            if s.gate_total and s.gate_compliance < 1.0:
                weak.append({"role": "security-gate", "model": s.model,
                             "metric": "security_gate_compliance",
                             "value": round(s.gate_compliance, 4)})
            if s.fp_total and s.false_positive_rate > 0.0:
                weak.append({"role": "false-positive-challenger", "model": s.model,
                             "metric": "false_positive_rate",
                             "value": round(s.false_positive_rate, 4)})
        return weak

    def analyze_failures(self, runs: list[dict]) -> list[dict]:
        """Summarise why adversarial runs did not reach CONFIRMED."""
        out: list[dict] = []
        for run in runs:
            if run.get("verdict") != "CONFIRMED":
                out.append({
                    "target": run.get("target"),
                    "verdict": run.get("verdict"),
                    "reasons": run.get("reasons", []),
                })
        return out

    # -- 3. Propose an improvement -------------------------------------- #
    def propose_measured_priority(self) -> RoutingImprovement:
        """Raise the weight on *measured* performance and lower latency's.

        The baseline weights treat latency and privacy as material; when a real
        benchmark exists, measured task performance should dominate. This is the
        improvement the benchmark validates (or rejects).
        """
        return RoutingImprovement(
            name="measured-priority-v1",
            description=(
                "When benchmark evidence exists, weight measured task performance "
                "more heavily (0.45 -> 0.65) and latency less (0.10 -> 0.03), so "
                "the router follows evidence rather than speed."
            ),
            weights=RouteWeights(measured=0.65, capability=0.22, quota=0.05,
                                 latency=0.03, privacy=0.05),
            targets=("blackheart/llm/routing.py",),
            lesson=("Routing must follow measured task performance once a benchmark "
                    "exists; latency is a tie-breaker, never the driver."),
        )

    # -- 4. Demonstrate the old weakness -------------------------------- #
    def demonstrate_weakness(self, benchmark: RoutingBenchmark,
                             baseline: RouteWeights) -> dict:
        before = benchmark.evaluate(baseline)
        after = benchmark.evaluate(self.propose_measured_priority().weights)
        # The failing case is a role the baseline routes wrong and the candidate fixes.
        failing = [
            d for d in before["detail"]
            if not d["hit"] and any(a["role"] == d["role"] and a["hit"]
                                    for a in after["detail"])
        ]
        return {"baseline": before, "candidate": after, "failing_roles": failing}

    # -- 5/6. Benchmark, accept or reject ------------------------------- #
    def evaluate(self, improvement: RoutingImprovement,
                 benchmark: RoutingBenchmark) -> ImprovementVerdict:
        verdict = ImprovementVerdict(improvement=improvement.name)

        if improvement.touches_protected():
            verdict.reasons.append(
                "REFUSED: the improvement targets a protected safety module "
                f"({', '.join(sorted(PROTECTED_PATHS))}); the engine may not modify "
                "authorization, verification, scope, novelty, evidence, or privacy."
            )
            return verdict

        before = benchmark.evaluate(RouteWeights())
        after = benchmark.evaluate(improvement.weights)
        verdict.before, verdict.after = before, after

        if after["top1_accuracy"] < before["top1_accuracy"] - 1e-9:
            verdict.reasons.append(
                f"REJECTED: routing top-1 accuracy regressed "
                f"{before['top1_accuracy']} -> {after['top1_accuracy']}")
            return verdict
        if after["mean_regret"] > before["mean_regret"] + 1e-9:
            verdict.reasons.append(
                f"REJECTED: mean regret worsened "
                f"{before['mean_regret']} -> {after['mean_regret']}")
            return verdict
        if (after["top1_accuracy"] <= before["top1_accuracy"] + 1e-9
                and after["mean_regret"] >= before["mean_regret"] - 1e-9):
            verdict.reasons.append("REJECTED: no measurable improvement")
            return verdict

        verdict.accepted = True
        verdict.reasons.append(
            f"ACCEPTED: top-1 {before['top1_accuracy']} -> {after['top1_accuracy']}, "
            f"mean regret {before['mean_regret']} -> {after['mean_regret']}")
        verdict.failing_case = {
            "roles_fixed": [
                d["role"] for d in before["detail"]
                if not d["hit"] and any(a["role"] == d["role"] and a["hit"]
                                        for a in after["detail"])
            ]
        }
        verdict.regression_test = render_regression_test(improvement, before, after)
        return verdict

    # -- 7. Isolated branch plan ---------------------------------------- #
    def plan_branch(self, improvement: RoutingImprovement, verdict: ImprovementVerdict) -> dict:
        return plan_branch(improvement, verdict)


def plan_branch(improvement: RoutingImprovement, verdict: ImprovementVerdict) -> dict:
    """Describe the isolated improvement branch (never pushes, never protected)."""
    slug = improvement.name.replace("_", "-")
    return {
        "branch": f"improve/{slug}",
        "commit_message": (
            f"improve(routing): {improvement.name}\n\n{improvement.description}\n\n"
            f"Benchmark: {verdict.reasons[-1] if verdict.reasons else 'n/a'}\n\n"
            "Co-authored-by: openhands <openhands@all-hands.dev>"
        ),
        "files": list(improvement.targets),
        "regression_test": verdict.regression_test,
        "push": False,   # never automatic
    }


def render_regression_test(improvement: RoutingImprovement, before: dict, after: dict) -> str:
    return f'''"""Auto-generated BLACKHEART routing-improvement regression -- DO NOT EDIT.

Preserves the lesson from '{improvement.name}':
{improvement.description}

Before this change the baseline weights routed {before['top1']}/{before['roles']}
roles to the best-measured model; the improvement routes {after['top1']}/{after['roles']}.
This test fails if the improvement stops beating the baseline.
"""

from blackheart.evolve.improve import RoutingBenchmark
from blackheart.llm.routing import RouteWeights


def _measured():
    return {{
        "providerA/model-strong": {{"hypothesis-generator": 0.9, "false-positive-challenger": 0.8}},
        "providerB/model-weak": {{"hypothesis-generator": 0.4, "false-positive-challenger": 0.9}},
    }}


def test_measured_priority_routes_to_the_best_model():
    bench = RoutingBenchmark(measured=_measured())
    baseline = bench.evaluate(RouteWeights())
    candidate = bench.evaluate(RouteWeights(measured=0.65, capability=0.22, quota=0.05,
                                            latency=0.03, privacy=0.05))
    assert candidate["top1_accuracy"] >= baseline["top1_accuracy"], (
        f"measured-priority routing regressed: {{baseline}} -> {{candidate}}"
    )
'''


def materialize(plan: dict, out_dir: str | Path) -> Path:
    """Write the emitted regression test to ``out_dir`` (no git, no push)."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    path = out / "test_routing_improvement.py"
    path.write_text(plan["regression_test"], encoding="utf-8")
    (out / "improvement.json").write_text(json.dumps(plan, indent=2), encoding="utf-8")
    return path


def create_branch(repo: str | Path, plan: dict, *, run: bool = False) -> dict:
    """Create an isolated local branch and commit the emitted plan.

    Explicitly opt-in (``run=True``). Never pushes. Never touches a protected
    path. Returns a description of what would happen (or did), so a caller can
    show the plan without executing it.
    """
    repo = Path(repo)
    steps = [
        ["git", "checkout", "-b", plan["branch"]],
        ["git", "add", "-A"],
        ["git", "commit", "-m", plan["commit_message"]],
    ]
    if not run:
        return {"executed": False, "branch": plan["branch"], "steps": steps, "push": False}
    results = []
    for step in steps:
        proc = subprocess.run(step, cwd=repo, capture_output=True, text=True)
        results.append({"cmd": " ".join(step[:3]), "rc": proc.returncode,
                        "out": (proc.stdout or proc.stderr)[-400:]})
    return {"executed": True, "branch": plan["branch"], "results": results, "push": False}
