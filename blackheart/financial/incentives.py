"""Mechanism design as a check: is any deviation in the declared space profitable?

The market sandbox prices *one* scenario. The question a protocol's economics
must answer is the other one: over the space of deviations an ordinary
participant can choose -- swap size, donation size, order, timing -- is *any* of
them profitable net of gas and bribe? If one is, the mechanism pays an actor to
misbehave, and no missing guard is needed for the loss.

The space is the operator's declaration, and it is the assumption: this module
enumerates the variants of a base scenario that the space names, runs each
through the sandbox, and reports the best net. It never invents a strategy the
space does not contain, and it never reads a profitable *unpriced* scenario as
profit -- an unpriced asset makes the result ``INCOMPLETE``, because a price was
missing, not because the attack failed.

A ``PROFITABLE_DEVIATION`` is a lead about the mechanism, never a finding: it is
priced on a model, and the model has to be the deployed one before it means money.
"""

from __future__ import annotations

import dataclasses
import itertools
from dataclasses import dataclass
from typing import Any, Optional

from ..manipulation.sandbox import INCOMPLETE as SANDBOX_INCOMPLETE
from ..manipulation.sandbox import PROFITABLE, Scenario, run_scenario

PROFITABLE_DEVIATION = "PROFITABLE_DEVIATION"
NO_PROFITABLE_DEVIATION = "NO_PROFITABLE_DEVIATION"
INCOMPLETE = "INCOMPLETE"


@dataclass(frozen=True)
class Deviation:
    params: dict[str, Any]
    net: int
    verdict: str

    def to_dict(self) -> dict:
        return {"params": dict(self.params), "net": self.net,
                "verdict": self.verdict}


@dataclass
class IncentiveResult:
    venue: str
    verdict: str
    strategies: int
    best: Optional[Deviation]
    profitable: tuple[Deviation, ...] = ()
    unpriced: tuple[str, ...] = ()
    reason: str = ""

    @property
    def exploited(self) -> bool:
        return self.verdict == PROFITABLE_DEVIATION

    def line(self) -> str:
        if self.verdict == PROFITABLE_DEVIATION:
            best = self.best
            params = ", ".join(f"{k}={v}" for k, v in (best.params.items()
                                                       if best else ()))
            return (f"PROFITABLE DEVIATION on {self.venue}: {params} nets "
                    f"{best.net if best else 0} over {self.strategies} declared "
                    f"strateg{'y' if self.strategies == 1 else 'ies'}; "
                    f"{len(self.profitable)} profitable of them")
        if self.verdict == NO_PROFITABLE_DEVIATION:
            return (f"NO PROFITABLE DEVIATION on {self.venue} over "
                    f"{self.strategies} declared strateg"
                    f"{'y' if self.strategies == 1 else 'ies'}; the space is the "
                    f"assumption, and a bounded space is not a proof for all "
                    f"strategies")
        return (f"INCOMPLETE on {self.venue}: {self.reason}"
                + (f"; unpriced: {', '.join(self.unpriced)}" if self.unpriced else ""))

    def to_dict(self) -> dict:
        return {"venue": self.venue, "verdict": self.verdict,
                "strategies": self.strategies,
                "best": self.best.to_dict() if self.best else None,
                "profitable": [d.to_dict() for d in self.profitable],
                "unpriced": list(self.unpriced), "reason": self.reason}


def _apply(base: Scenario, choice: dict[str, Any]) -> Scenario:
    steps = list(base.steps)
    for key, value in choice.items():
        index_text, _, param = key.partition(":")
        index = int(index_text)
        if index >= len(steps):
            raise ValueError(f"the space names step {index}, the scenario has "
                             f"{len(steps)}")
        params = dict(steps[index].params)
        params[param] = value
        steps[index] = dataclasses.replace(steps[index], params=params)
    return dataclasses.replace(base, steps=tuple(steps))


def check_incentives(base: Scenario, space: dict[str, list[Any]], *,
                     limit: int = 256) -> IncentiveResult:
    """Enumerate the declared deviations and price every one of them.

    ``space`` maps ``"<step index>:<param>"`` to the values the deviation may
    take, e.g. ``{"0:amount_in": [10**18, 10**20]}`` for a swap size. The cross
    product is the declared space, capped by ``limit``.
    """
    keys = sorted(space)
    values = [space[key] for key in keys]
    total = 1
    for choices in values:
        total *= max(len(choices), 1)
    if total > limit:
        return IncentiveResult(
            base.venue, INCOMPLETE, 0, None,
            reason=(f"the declared space has {total} strateg(ies), above the "
                    f"{limit} limit; it was not priced"))
    profitable: list[Deviation] = []
    best: Optional[Deviation] = None
    unpriced: list[str] = []
    strategies = 0
    for combination in itertools.product(*values) if values else [()]:
        choice = dict(zip(keys, combination))
        result = run_scenario(_apply(base, choice))
        strategies += 1
        deviation = Deviation(choice, result.net, result.verdict)
        if result.verdict == SANDBOX_INCOMPLETE:
            unpriced.extend(note for note in result.notes
                            if note.startswith("unpriced"))
            continue
        if best is None or result.net > best.net:
            best = deviation
        if result.verdict == PROFITABLE:
            profitable.append(deviation)
    if profitable:
        return IncentiveResult(
            base.venue, PROFITABLE_DEVIATION, strategies,
            max(profitable, key=lambda d: d.net), tuple(profitable),
            tuple(sorted(set(unpriced))),
            reason="the mechanism pays at least one declared deviation")
    if unpriced:
        return IncentiveResult(
            base.venue, INCOMPLETE, strategies, best, (), tuple(sorted(set(unpriced))),
            reason="a declared strategy could not be priced, so its profitability "
                   "is unknown")
    return IncentiveResult(
        base.venue, NO_PROFITABLE_DEVIATION, strategies, best,
        reason="no declared deviation is profitable net of gas and bribe")
