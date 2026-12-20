"""Mechanism design: is any declared deviation profitable?

The bar: a sandwich over a large victim is a PROFITABLE_DEVIATION with the size
named; a lone swap is NO_PROFITABLE_DEVIATION (the fee is a real cost); an
unpriced asset is INCOMPLETE, never "unprofitable"; a space above the limit is
refused, not sampled.
"""

from __future__ import annotations

from blackheart.financial.incentives import (
    INCOMPLETE, NO_PROFITABLE_DEVIATION, PROFITABLE_DEVIATION, check_incentives,
)
from blackheart.manipulation.sandbox import Scenario, Step


def _sandwich(victim: int) -> Scenario:
    return Scenario(
        venue="constant_product",
        state={"reserve_x": 10**24, "reserve_y": 10**24, "fee_bps": 30},
        holdings={"x": 10**23}, prices={"x": 1, "y": 1},
        steps=(Step("swap", {"direction": "x->y", "amount": 10**23}),
               Step("victim_swap", {"direction": "x->y", "amount": victim}),
               Step("swap", {"direction": "y->x", "amount": "all"})),
        gas_units=200_000, gas_price_wei=10**9,
    )


def test_a_declared_space_with_a_profitable_size_is_named():
    result = check_incentives(_sandwich(10**21),
                              {"1:amount": [10**21, 10**23, 10**25]})
    assert result.verdict == PROFITABLE_DEVIATION
    assert result.profitable
    assert result.best is not None and result.best.net > 0
    assert "PROFITABLE DEVIATION" in result.line()


def test_a_lone_swap_is_not_a_profitable_deviation():
    lone = Scenario(
        venue="constant_product",
        state={"reserve_x": 10**24, "reserve_y": 10**24, "fee_bps": 30},
        holdings={"x": 10**23}, prices={"x": 1, "y": 1},
        steps=(Step("swap", {"direction": "x->y", "amount": 10**22}),),
        gas_units=200_000, gas_price_wei=10**9,
    )
    result = check_incentives(lone, {"0:amount": [10**20, 10**21, 10**22]})
    assert result.verdict == NO_PROFITABLE_DEVIATION
    assert "space is the assumption" in result.line()


def test_an_unpriced_asset_is_incomplete_not_unprofitable():
    unpriced = Scenario(
        venue="constant_product",
        state={"reserve_x": 10**24, "reserve_y": 10**24, "fee_bps": 30},
        holdings={"x": 10**23}, prices={},
        steps=(Step("swap", {"direction": "x->y", "amount": 10**22}),),
    )
    result = check_incentives(unpriced, {"0:amount": [10**22]})
    assert result.verdict == INCOMPLETE
    assert result.unpriced


def test_a_space_above_the_limit_is_refused_not_sampled():
    result = check_incentives(_sandwich(10**21),
                              {"1:amount": [10**18 + i for i in range(10)]},
                              limit=4)
    assert result.verdict == INCOMPLETE
    assert "above the" in result.reason
