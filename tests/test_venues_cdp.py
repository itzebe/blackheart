"""Curve Stablecoin CDP liquidation accounting: exact, and consistent.

Tests the _get_f_remove / _health / debt-split formulas the controller uses to
decide how much collateral a liquidator removes for a given debt fraction. The
band/EMA oracle valuation is NOT modelled (named gap); these assert only that the
accounting is internally consistent and never lets a liquidator remove more
collateral than the debt fraction.
"""

from __future__ import annotations

from blackheart.venues.cdp import (
    DEAD_SHARES,
    MAX_P_O_CHG,
    PREV_P_O_DELAY,
    WAD,
    Band,
    CDPPool,
    get_dynamic_fee,
    get_f_remove,
    get_x_down,
    get_xy_up_pool,
    get_y_up,
    health,
    health_from_band,
    health_pool,
    limit_p_o,
    liquidate_accounting,
    liquidation_split,
    p_oracle_up,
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


def test_p_oracle_up_zero_is_base_price_and_steps_by_the_band_ratio():
    A = 100
    base = 3000 * WAD
    assert p_oracle_up(0, base, A) == base
    for n in (-2, -1, 0, 1, 2):
        assert abs(p_oracle_up(n + 1, base, A) - p_oracle_up(n, base, A) * (A - 1) // A) <= 1


def test_get_x_down_covers_the_debt_and_grows_with_collateral():
    A = 100
    p_o = 3000 * WAD
    p_o_up = p_oracle_up(0, p_o, A)
    previous = -1
    for y in (WAD // 2, WAD, 2 * WAD, 5 * WAD):
        x_down = get_x_down(1000 * WAD, y, p_o, p_o_up, A)
        assert x_down >= 1000 * WAD          # never less than the debt it must repay
        assert x_down >= previous
        previous = x_down


def test_get_y_up_covers_the_collateral():
    A = 100
    p_o = 3000 * WAD
    p_o_up = p_oracle_up(0, p_o, A)
    assert get_y_up(1000 * WAD, WAD, p_o, p_o_up, A) >= WAD


def test_health_from_band_is_zero_at_the_discounted_collateral_value():
    A = 100
    p_o = 3000 * WAD
    p_o_up = p_oracle_up(0, p_o, A)
    x_down = get_x_down(1000 * WAD, 2 * WAD, p_o, p_o_up, A)
    discount = WAD // 10
    # debt equal to the discounted collateral value sits exactly on the line
    assert health_from_band(1000 * WAD, 2 * WAD, p_o, p_o_up, A,
                            x_down * (WAD - discount) // WAD, discount) == 0


def test_multi_band_withdraw_pays_the_users_proportional_slice():
    x, y, ts = 1_000_000, 1000, 1_000_000
    bands = {n: Band(x=x, y=y, total_shares=ts) for n in (0, 1, 2)}
    shares = {n: ts for n in (0, 1, 2)}
    pool = CDPPool(bands=bands, user_shares=shares, min_band=0, max_band=2)
    total_x, total_y = pool.withdraw(WAD)
    per_x = (x + 1) * ts // (ts + DEAD_SHARES)
    assert total_x == 3 * per_x
    assert total_x <= 3 * x
    for n in (0, 1, 2):
        assert pool.bands[n].x == 0 and pool.bands[n].y == 0
        assert pool.user_shares[n] == 0


def test_withdraw_never_exceeds_the_bands_balance():
    x = y = ts = 10**18
    pool = CDPPool(bands={0: Band(x=x, y=y, total_shares=ts)},
                   user_shares={0: ts}, min_band=0, max_band=0)
    total_x, total_y = pool.withdraw(WAD)
    assert total_x <= x and total_y <= y


def test_a_partial_withdraw_leaves_the_rest_of_the_position():
    x, y, ts = 1_000_000, 1000, 1_000_000
    pool = CDPPool(bands={0: Band(x=x, y=y, total_shares=ts)},
                   user_shares={0: ts}, min_band=0, max_band=0)
    total_x, _ = pool.withdraw(WAD // 2)
    assert 0 < total_x <= x // 2 + 1
    assert 0 < pool.user_shares[0] <= ts // 2 + 1


def test_limit_p_o_clamps_an_abrupt_upward_move_and_fees_it():
    old = 3000 * WAD
    p_new, fee = limit_p_o(2 * old, old, 0, 0)
    assert p_new == old * MAX_P_O_CHG // WAD     # clamped to the +25% band
    assert 0 < fee < WAD                          # a real fee, never 100%


def test_limit_p_o_clamps_an_abrupt_downward_move():
    old = 3000 * WAD
    p_new, _ = limit_p_o(old // 2, old, 0, 0)
    assert p_new == old * WAD // MAX_P_O_CHG      # clamped to the -20% band


def test_limit_p_o_keeps_an_in_range_move():
    old = 3000 * WAD
    assert limit_p_o(old, old, 0, PREV_P_O_DELAY) == (old, 0)


def test_dynamic_fee_is_zero_in_band_and_bounded():
    A = 100
    p_o_up = p_oracle_up(0, 3000 * WAD, A)
    p_o_down = p_o_up * (A - 1) // A
    assert get_dynamic_fee((p_o_up + p_o_down) // 2, p_o_up, A) == 0
    assert get_dynamic_fee(p_o_down, p_o_up, A) >= 0
    assert get_dynamic_fee(2 * p_o_up, p_o_up, A) < WAD // 4


def _three_band_pool(p_o):
    ts = 10**6 * WAD
    return CDPPool(
        bands={n: Band(x=1000 * WAD, y=WAD, total_shares=ts) for n in (0, 1, 2)},
        user_shares={n: ts for n in (0, 1, 2)}, min_band=0, max_band=2,
        base_price=p_o, active_band=1,
    )


def test_single_band_pool_matches_the_single_band_valuation():
    A = 100
    p_o = 3000 * WAD
    ts = 10**6 * WAD
    pool = CDPPool(bands={0: Band(x=1000 * WAD, y=WAD, total_shares=ts)},
                   user_shares={0: ts}, min_band=0, max_band=0,
                   base_price=p_o, active_band=0)
    p_o_up = p_oracle_up(0, p_o, A)
    expected = get_x_down(1000 * WAD, WAD, p_o, p_o_up, A) * ts // (ts + DEAD_SHARES)
    assert get_xy_up_pool(pool, p_o, A, False) == expected


def test_a_multi_band_position_sums_its_bands():
    A = 100
    p_o = 3000 * WAD
    pool = _three_band_pool(p_o)
    total = get_xy_up_pool(pool, p_o, A, False)
    expected = 0
    p_o_down = p_oracle_up(0, p_o, A)
    ts = 10**6 * WAD
    for n in (0, 1, 2):
        p_o_up = p_o_down
        p_o_down = p_o_up * (A - 1) // A
        x = 1000 * WAD if n <= 1 else 0     # borrowed below the active band
        y = WAD if n >= 1 else 0            # collateral above the active band
        expected += get_x_down(x, y, p_o, p_o_up, A) * ts // (ts + DEAD_SHARES)
    assert total == expected


def test_multi_band_health_is_zero_at_the_discounted_value():
    A = 100
    p_o = 3000 * WAD
    pool = _three_band_pool(p_o)
    x_down = get_xy_up_pool(pool, p_o, A, False)
    discount = WAD // 10
    assert health_pool(pool, p_o, A, x_down * (WAD - discount) // WAD, discount) == 0
