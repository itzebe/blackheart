"""Curve Stablecoin CDP liquidation accounting: exact, and consistent.

Tests the _get_f_remove / _health / debt-split formulas the controller uses to
decide how much collateral a liquidator removes for a given debt fraction. The
band/EMA oracle valuation is NOT modelled (named gap); these assert only that the
accounting is internally consistent and never lets a liquidator remove more
collateral than the debt fraction.
"""

from __future__ import annotations

from blackheart.venues.cdp import (
    WAD,
    get_f_remove,
    health,
    liquidate_accounting,
    liquidation_split,
)


def test_self_liquidation_removes_exactly_the_debt_fraction():
    assert get_f_remove(WAD // 2, 0) == WAD // 2


def test_full_liquidation_removes_all_collateral():
    assert get_f_remove(WAD, 0) == WAD
    assert get_f_remove(WAD, WAD // 10) == WAD


def test_zero_fraction_removes_nothing():
    assert get_f_remove(0, WAD // 10) == 0


def test_a_discounted_liquidation_never_removes_more_than_the_debt_fraction():
    for health_limit in (WAD // 20, WAD // 10, WAD // 2):
        for frac in range(WAD // 20, WAD, WAD // 20):
            assert get_f_remove(frac, health_limit) <= frac


def test_get_f_remove_is_monotonic_in_the_debt_fraction():
    health_limit = WAD // 10
    previous = -1
    for frac in range(0, WAD + 1, WAD // 50):
        current = get_f_remove(frac, health_limit)
        assert current >= previous
        previous = current


def test_health_sign_tracks_collateral_against_debt():
    debt = 100 * WAD
    assert health(100 * WAD, debt, 0) == 0            # exactly at the line
    assert health(101 * WAD, debt, 0) > 0             # over-collateralized
    assert health(99 * WAD, debt, 0) < 0              # under-collateralized
    # a discount makes the same collateral read as less healthy
    assert health(100 * WAD, debt, WAD // 10) < 0


def test_the_debt_split_conserves_debt_and_rounds_up():
    debt = 123456789
    for frac in (WAD // 3, WAD // 2, WAD, 7):
        repaid, final_debt = liquidation_split(debt, frac)
        assert repaid + final_debt == debt
        assert repaid == -(-debt * frac // WAD)        # ceiling


def test_a_full_liquidation_zeroes_the_debt_and_removes_all_collateral():
    out = liquidate_accounting(
        debt=100 * WAD, frac=WAD, discount=WAD // 10,
        xy_stable=100 * WAD, xy_collateral=150 * WAD, approval=False,
    )
    assert out.final_debt == 0
    assert out.f_remove == WAD
    assert out.repaid == 100 * WAD
    assert out.collateral_to_liquidator == 150 * WAD


def test_a_partial_liquidation_conserves_debt():
    out = liquidate_accounting(
        debt=100 * WAD, frac=WAD // 2, discount=WAD // 10,
        xy_stable=40 * WAD, xy_collateral=70 * WAD, approval=False,
    )
    assert out.repaid + out.final_debt == 100 * WAD
    assert out.f_remove <= WAD // 2
