"""Parallel strategies must produce exactly the sequential portfolio's result."""

from __future__ import annotations

import contextvars
from dataclasses import dataclass

from blackheart.assurance import PortfolioConfig, run_portfolio
from blackheart.invariants.engine import InvariantSpec, OpSpec, PureState
from blackheart.parallel import map_parallel


@dataclass
class _State:
    balance: int = 0


class _Counter(PureState):
    name = "counter"

    def reset(self):
        return _State()

    def ops(self):
        return [OpSpec("add", ["attacker"], {"amount": [1, 2, 3]})]

    def invariants(self):
        return [InvariantSpec("bounded", "balance <= 3", lambda s: s.balance <= 3)]

    def step(self, state, op_name, actor, params):
        if op_name == "add":
            state.balance += int(params["amount"])

    def snapshot(self, state):
        return {"balance": state.balance}


_BASE = dict(
    strategies=("exhaustive", "random"),
    certify_depth=2,
    certify_max_sequences=500,
    random_runs=20,
    random_depth=3,
    price_findings=False,
)


def _shape(result) -> list[tuple]:
    return [(v["invariant_id"], v["length"],
             tuple((s["actor"], s["action"], tuple(sorted(s["params"].items())))
                   for s in v["minimal_sequence"]))
            for v in result.violations]


def test_parallel_matches_sequential():
    seq = run_portfolio(_Counter(), PortfolioConfig(workers=1, **_BASE))
    par = run_portfolio(_Counter(), PortfolioConfig(workers=4, **_BASE))
    assert _shape(seq) == _shape(par)
    assert [s.strategy for s in seq.stages] == [s.strategy for s in par.stages]
    assert [s.invariants_found for s in seq.stages] == \
           [s.invariants_found for s in par.stages]


def test_map_parallel_propagates_context():
    """The compatibility authority is a ContextVar; workers must inherit it."""
    authority = contextvars.ContextVar("test_authority", default=None)
    authority.set("granted")
    outcomes = map_parallel([1, 2, 3], lambda _: authority.get(), workers=3)
    assert [o.value for o in outcomes] == ["granted", "granted", "granted"]


def test_non_isolated_target_stays_sequential():
    class _NonIsolated:
        # No PureState and no state_is_isolated: must not run concurrently.
        name = "counter"

        def reset(self):
            return _State()

        def ops(self):
            return [OpSpec("add", ["attacker"], {"amount": [1, 2, 3]})]

        def invariants(self):
            return [InvariantSpec("bounded", "balance <= 3",
                                  lambda s: s.balance <= 3)]

        def step(self, state, op_name, actor, params):
            if op_name == "add":
                state.balance += int(params["amount"])

        def snapshot(self, state):
            return {"balance": state.balance}

    result = run_portfolio(_NonIsolated(), PortfolioConfig(workers=4, **_BASE))
    assert result.violations
    assert [s.strategy for s in result.stages] == ["exhaustive", "random"]
