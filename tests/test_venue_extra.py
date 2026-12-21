"""The two new priced venues discriminate: the same attack is PROFITABLE on the
vulnerable market and UNPROFITABLE on its control.

A venue that prices every scenario the same way is not a model. These pin the
load-bearing property the market sandbox exists for -- discrimination -- plus the
honesty rules: capital is never invented, and a missing state key is INCOMPLETE.
"""

from __future__ import annotations

import pytest

from blackheart.manipulation.sandbox import Scenario, Step, run_scenario


def _run(**scenario) -> object:
    return run_scenario(Scenario.from_dict(scenario))


def test_a_univ4_hook_drain_is_profitable_and_the_guarded_pool_refuses_it() -> None:
    attack = {"venue": "univ4", "state": {"reserve_x": 1_000, "reserve_y": 1_000},
              "steps": [{"kind": "hook_drain", "params": {"amount": 500}}],
              "prices": {"x": 1, "y": 1}}
    control = {**attack, "state": {"reserve_x": 1_000, "reserve_y": 1_000,
                                   "guarded": True}}
    vuln, guarded = _run(**attack), _run(**control)
    assert vuln.verdict == "PROFITABLE" and vuln.net == 500
    assert guarded.verdict == "UNPROFITABLE" and guarded.net == 0


def test_a_univ4_hook_drain_needs_reserves() -> None:
    result = _run(venue="univ4", state={"reserve_x": 0, "reserve_y": 0},
                  steps=[{"kind": "hook_drain", "params": {"amount": 500}}],
                  prices={"x": 1})
    assert result.verdict == "UNPROFITABLE"


def test_an_intent_fill_below_the_limit_is_profitable_and_guarded_refuses() -> None:
    attack = {"venue": "intent",
              "state": {"min_out": 100, "quote": 80, "fill_amount": 10},
              "steps": [{"kind": "fill", "params": {"out": 80}}],
              "holdings": {"quote": 80}, "prices": {"asset": 10, "quote": 1}}
    control = {**attack, "state": {**attack["state"], "guarded": True}}
    vuln, guarded = _run(**attack), _run(**control)
    assert vuln.verdict == "PROFITABLE" and vuln.net == 20
    assert guarded.verdict == "UNPROFITABLE" and guarded.net == 0


def test_an_intent_fill_without_capital_is_not_invented() -> None:
    result = _run(venue="intent",
                  state={"min_out": 100, "quote": 80, "fill_amount": 10},
                  steps=[{"kind": "fill", "params": {"out": 80}}],
                  prices={"asset": 10, "quote": 1})
    assert result.verdict == "UNPROFITABLE"


@pytest.mark.parametrize("venue,state", [
    ("univ4", {}),
    ("intent", {"min_out": 100}),
])
def test_missing_state_is_incomplete_not_clean(venue: str, state: dict) -> None:
    result = _run(venue=venue, state=state, steps=[], prices={})
    assert result.verdict == "INCOMPLETE"
    assert any("missing" in note for note in result.notes)
