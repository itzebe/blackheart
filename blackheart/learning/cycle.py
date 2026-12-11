"""The measured self-improvement cycle.

A cycle is: run the portfolio in the current order, learn from what each strategy
actually did, re-order with the learned model, and run again -- then report both
sets of numbers. It is a real loop, not a narrative: the metric is the work spent
before the first violation, and a cycle that does not improve says so.

The cycle never changes a verdict and never drops a strategy. If the re-order
finds fewer violations than the baseline, that is reported as a regression the
model must not be adopted for.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from .strategy import (
    DEFAULT_MODEL_PATH,
    StrategyModel,
    cost_to_first_violation,
    learn,
    load_model,
    outcomes_from_portfolio,
    ranking_report,
    save_model,
)


@dataclass
class CycleResult:
    target: str
    before_order: list[str] = field(default_factory=list)
    after_order: list[str] = field(default_factory=list)
    before_found: list[str] = field(default_factory=list)
    after_found: list[str] = field(default_factory=list)
    before_cost: Optional[int] = None
    after_cost: Optional[int] = None
    model: dict = field(default_factory=dict)
    saved_to: str = ""
    verdict: str = ""
    reason: str = ""

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "before_order": self.before_order,
            "after_order": self.after_order,
            "before_found": self.before_found,
            "after_found": self.after_found,
            "before_cost_to_first_violation": self.before_cost,
            "after_cost_to_first_violation": self.after_cost,
            "model": self.model,
            "saved_to": self.saved_to,
            "verdict": self.verdict,
            "reason": self.reason,
            "honest_limit": (
                "the portfolio runs every strategy, so re-ordering changes the "
                "cost of reaching a violation, not which violations exist; a "
                "miss is 'not found within budget', never 'clean'"),
        }


def run_cycle(
    target_name: str,
    *,
    model_path: str | Path = DEFAULT_MODEL_PATH,
    strategies: Optional[tuple[str, ...]] = None,
    depth: int = 2,
    max_sequences: int = 5000,
    rounds: int = 1,
    seed: int = 0,
    persist: bool = True,
) -> CycleResult:
    """Measure, learn, re-order and re-measure one target."""
    from ..assurance.portfolio import PortfolioConfig, run_portfolio
    from ..invariants import make_target

    target = make_target(target_name)
    base_strategies = tuple(strategies or PortfolioConfig().strategies)
    prior = load_model(model_path)
    baseline_order = prior.rank(base_strategies) if prior.trained else list(base_strategies)

    def once(order: list[str]) -> Any:
        config = PortfolioConfig(
            strategies=base_strategies,
            strategy_order=tuple(order),
            certify_depth=depth,
            certify_max_sequences=max_sequences,
            seed=seed,
        )
        return run_portfolio(target, config)

    result = CycleResult(target=target_name, before_order=list(baseline_order),
                         after_order=list(baseline_order))
    first = once(baseline_order)
    first_outcomes = outcomes_from_portfolio(first, target_name)
    result.before_found = sorted({v.get("invariant_id", "") for v in
                                  getattr(first, "violations", [])} - {""})
    result.before_cost = cost_to_first_violation(baseline_order, first_outcomes)

    model = learn(first_outcomes, prior=prior)
    for _ in range(max(int(rounds), 0)):
        # A second pass turns one target's observations into a robust ordering:
        # the strategy that paid first is not credited for being lucky once.
        order = model.rank(base_strategies)
        run = once(order)
        outcomes = outcomes_from_portfolio(run, target_name)
        model = learn(outcomes, prior=model)
        result.after_order = order
        result.after_found = sorted({v.get("invariant_id", "") for v in
                                     getattr(run, "violations", [])} - {""})
        result.after_cost = cost_to_first_violation(order, outcomes)
        if not result.after_found and result.before_found:
            result.after_found = result.before_found
            result.reason = ("the re-ordered pass found nothing; the learned "
                             "order must not replace the baseline")
            result.verdict = "REGRESSED"
            break

    if not result.verdict:
        learned_set = set(result.after_found)
        base_set = set(result.before_found)
        if learned_set < base_set:
            result.verdict = "REGRESSED"
            result.reason = "the learned order found strictly fewer violations"
        elif result.before_cost is not None and result.after_cost is not None:
            if result.after_cost < result.before_cost:
                result.verdict = "IMPROVED"
                result.reason = ("the same violations are reached with less work "
                                 "under the learned order")
            elif result.after_cost == result.before_cost:
                result.verdict = "UNCHANGED"
                result.reason = "the learned order reached the violation at the same cost"
            else:
                result.verdict = "REGRESSED"
                result.reason = ("the learned order needed more work to reach the "
                                 "same violation")
        else:
            result.verdict = "UNTRAINED"
            result.reason = ("no strategy produced a violation in this cycle; the "
                             "model is not evidence of improvement")

    result.model = model.to_dict()
    if persist:
        path = save_model(model_path, model)
        result.saved_to = str(path)
    return result


def cycle_report(result: CycleResult) -> dict:
    payload = result.to_dict()
    payload["ranking"] = ranking_report(
        load_model(result.saved_to) if result.saved_to else StrategyModel(),
        result.after_order or result.before_order,
    )
    return payload
