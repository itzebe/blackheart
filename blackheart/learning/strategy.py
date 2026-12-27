"""Learning from the engine's own outcomes: a strategy model and a measured cycle.

The engine runs every strategy; what an outcome teaches is *which strategy pays
first*, not which strategies exist. So this layer learns two things only:

* a success rate per strategy (Laplace-smoothed, so three lucky hits are not a
  proven winner), and
* the cost each strategy spent before it produced a violation,

and it uses them to **order** the portfolio. It never removes a strategy, never
changes a verdict, and never upgrades a lead: a re-order that drops the
certifier would trade a proof for a guess.

Two honest properties are load-bearing:

* an empty model is ``UNTRAINED``, not a claim of improvement, and
* a cycle reports the measured before/after numbers even when they are equal;
  "no change" is a result, not a failure to dress up.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Optional

MODEL_SCHEMA = "blackheart.strategy-model/1"
DEFAULT_MODEL_PATH = "research/learning/strategy-model.json"


@dataclass(frozen=True)
class Outcome:
    """One strategy's result on one target."""

    strategy: str
    target: str
    found: bool
    cost: int = 1
    source: str = "portfolio"

    def to_dict(self) -> dict:
        return {
            "strategy": self.strategy,
            "target": self.target,
            "found": self.found,
            "cost": self.cost,
            "source": self.source,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Outcome":
        return cls(
            strategy=str(data.get("strategy", "")),
            target=str(data.get("target", "")),
            found=bool(data.get("found", False)),
            cost=int(data.get("cost", 1) or 1),
            source=str(data.get("source", "record")),
        )


@dataclass
class StrategyStats:
    trials: int = 0
    wins: int = 0
    cost: int = 0

    @property
    def success_rate(self) -> float:
        """Laplace-smoothed: a win rate never reaches 1.0 on a small sample."""
        return (self.wins + 1.0) / (self.trials + 2.0)

    @property
    def mean_cost(self) -> float:
        return (self.cost / self.trials) if self.trials else 1.0

    @property
    def score(self) -> float:
        """Reliability first, cost as the tie-break.

        The portfolio runs every strategy, so the only thing an ordering changes
        is *when* the first violation appears. A strategy that never finds one is
        worthless at any price, so a cheap-but-blind strategy must not outrank a
        reliable one (that mistake moved ``adaptive`` ahead of ``exhaustive`` and
        the cycle correctly called it a regression).
        """
        return self.success_rate

    def to_dict(self) -> dict:
        return {
            "trials": self.trials,
            "wins": self.wins,
            "cost": self.cost,
            "success_rate": round(self.success_rate, 6),
            "mean_cost": round(self.mean_cost, 3),
            "score": round(self.score, 6),
        }


@dataclass
class StrategyModel:
    """The learned ordering prior. It orders work; it decides nothing."""

    entries: dict[str, StrategyStats] = field(default_factory=dict)
    observations: int = 0
    targets: list[str] = field(default_factory=list)
    schema: str = MODEL_SCHEMA

    @property
    def trained(self) -> bool:
        return self.observations > 0 and bool(self.entries)

    def score(self, strategy: str) -> float:
        stats = self.entries.get(strategy)
        return stats.score if stats is not None else 0.0

    def rank(self, strategies: Iterable[str]) -> list[str]:
        """Every strategy, most reliable first, then cheapest; unknown keep place.

        A strategy with no observation sorts after every observed strategy, but
        it is never dropped -- the portfolio still runs it.
        """
        original = list(strategies)
        known = {name: index for index, name in enumerate(original)}
        observed = {name for name, stats in self.entries.items() if stats.trials}

        def key(name: str) -> tuple:
            if name not in observed:
                return (1, 0.0, 0.0, known[name])
            stats = self.entries[name]
            return (0, -stats.success_rate, stats.mean_cost, known[name])

        return sorted(original, key=key)

    def record(self, outcome: Outcome) -> None:
        stats = self.entries.setdefault(outcome.strategy, StrategyStats())
        stats.trials += 1
        stats.cost += max(int(outcome.cost), 0)
        if outcome.found:
            stats.wins += 1
        self.observations += 1
        if outcome.target and outcome.target not in self.targets:
            self.targets.append(outcome.target)

    def to_dict(self) -> dict:
        return {
            "schema": self.schema,
            "observations": self.observations,
            "targets": list(self.targets),
            "strategies": {name: stats.to_dict()
                           for name, stats in sorted(self.entries.items())},
            "digest": self.digest,
        }

    @property
    def digest(self) -> str:
        payload = json.dumps(
            {"entries": {name: [s.trials, s.wins, s.cost]
                         for name, s in sorted(self.entries.items())},
             "observations": self.observations},
            sort_keys=True,
        )
        return hashlib.sha256(payload.encode()).hexdigest()

    @classmethod
    def from_dict(cls, data: dict) -> "StrategyModel":
        model = cls(observations=int(data.get("observations", 0) or 0),
                    targets=list(data.get("targets") or []))
        for name, stats in (data.get("strategies") or {}).items():
            model.entries[name] = StrategyStats(
                trials=int(stats.get("trials", 0) or 0),
                wins=int(stats.get("wins", 0) or 0),
                cost=int(stats.get("cost", 0) or 0),
            )
        return model


def outcomes_from_portfolio(result: Any, target: str) -> list[Outcome]:
    """Read a ``PortfolioResult``'s stages as observations.

    ``cost`` is the work the stage actually spent when the engine recorded it, so
    a strategy is not credited with being cheap on a stage that never ran.
    """
    outcomes: list[Outcome] = []
    stages: Any = getattr(result, "stages", ()) or ()
    for stage in stages:
        strategy = str(getattr(stage, "strategy", "") or "")
        if not strategy or getattr(stage, "error", None):
            continue
        found = bool(getattr(stage, "invariants_found", ()) or
                     int(getattr(stage, "violations_found", 0) or 0))
        cost = max(int(getattr(stage, "sequences", 0) or 0), 1)
        outcomes.append(Outcome(strategy=strategy, target=target,
                                found=found, cost=cost))
    return outcomes


def learn(outcomes: Iterable[Outcome],
          prior: Optional[StrategyModel] = None) -> StrategyModel:
    """Fold observations into a model. The prior is the durable memory."""
    model = (StrategyModel.from_dict(json.loads(json.dumps(prior.to_dict())))
             if prior is not None else StrategyModel())
    for outcome in outcomes:
        model.record(outcome)
    return model


def save_model(path: str | Path, model: StrategyModel) -> Path:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(model.to_dict(), indent=2, sort_keys=True),
                   encoding="utf-8")
    return out


def load_model(path: str | Path) -> StrategyModel:
    file = Path(path)
    if not file.exists():
        return StrategyModel()
    try:
        return StrategyModel.from_dict(json.loads(file.read_text(encoding="utf-8")))
    except (ValueError, OSError):
        # A corrupt model is not an empty one: refuse to pretend it is trained.
        return StrategyModel()


def ranking_report(model: StrategyModel, strategies: Iterable[str]) -> dict:
    original = list(strategies)
    ordered = model.rank(original)
    return {
        "trained": model.trained,
        "observations": model.observations,
        "targets": list(model.targets),
        "digest": model.digest,
        "before": original,
        "after": ordered,
        "changed": ordered != original,
        "scores": {name: round(model.score(name), 6) for name in original},
        "stats": {name: vars(model.entries[name]) for name in original
                  if name in model.entries},
    }


def cost_to_first_violation(order: Iterable[str],
                            outcomes: Iterable[Outcome]) -> Optional[int]:
    """Work spent before the first strategy in ``order`` produced a violation.

    ``None`` means no strategy in the order found anything: a miss is reported as
    a miss, never as zero cost.
    """
    by_strategy: dict[str, list[Outcome]] = {}
    for outcome in outcomes:
        by_strategy.setdefault(outcome.strategy, []).append(outcome)
    spent = 0
    for strategy in order:
        found = [o for o in by_strategy.get(strategy, []) if o.found]
        if found:
            return spent
        spent += sum(max(o.cost, 1) for o in by_strategy.get(strategy, []))
    return None
