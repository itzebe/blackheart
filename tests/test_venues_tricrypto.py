"""Tricrypto-NG invariant solver: exactness of the helpers and scale invariance of D.

A converged D means "the invariant is consistent for these balances", never "the
pool is safe".
"""

from __future__ import annotations

from blackheart.venues.tricrypto import (
    A_MULTIPLIER,
    WAD,
    _icbrt,
    _sort,
    newton_D,
)

ANN = 27 * 100 * A_MULTIPLIER     # A = 100
GAMMA = 10**16                    # gamma = 0.01e18


def test_icbrt_is_an_exact_floor_cube_root():
    for k in range(1, 60):
        c = k**3
        assert _icbrt(c) == k
        assert _icbrt(c + 1) == k          # floor
        assert _icbrt(c - 1) == k - 1
    assert _icbrt(0) == 0


def test_sort_is_descending():
    assert _sort((1, 3, 2)) == [3, 2, 1]
    assert _sort((5, 5, 1)) == [5, 5, 1]
    assert _sort((2, 9, 4)) == [9, 4, 2]


def test_newton_D_on_equal_balances_is_three_times_x():
    x = [10**24, 10**24, 10**24]
    d = newton_D(ANN, GAMMA, x)
    assert abs(d - 3 * 10**24) <= 3 * 10**24 // 10**6


def test_newton_D_is_scale_invariant():
    x = [10**24, 2 * 10**24, 3 * 10**24]
    d1 = newton_D(ANN, GAMMA, x)
    d2 = newton_D(ANN, GAMMA, [10 * v for v in x])
    assert abs(d2 - 10 * d1) <= 10 * d1 // 10**6


def test_newton_D_converges_for_unbalanced_balances():
    x = [10**24, 2 * 10**24, 5 * 10**24]
    d = newton_D(ANN, GAMMA, x)
    assert 0 < d < sum(x)                  # D never exceeds the sum


def test_newton_y_recovers_the_balance_given_D():
    from blackheart.venues.tricrypto import newton_y
    x = [10**24, 2 * 10**24, 3 * 10**24]
    d = newton_D(ANN, GAMMA, x)
    for i in range(3):
        y = newton_y(ANN, GAMMA, x, d, i)
        assert abs(y - x[i]) <= x[i] // 10**6   # y[i] recovers x[i]


def test_a_swap_loses_value_and_preserves_D():
    from blackheart.venues.tricrypto import get_dy, newton_y
    xp = [10**24, 10**24, 10**24]
    d = newton_D(ANN, GAMMA, xp)
    ps = [WAD, WAD]
    prec = [1, 1, 1]
    dx = 10**21
    dy = get_dy(ANN, GAMMA, d, xp, ps, prec, 0, 1, dx)
    assert 0 < dy < dx                       # a swap loses value even without a fee
    after = list(xp)
    after[0] += dx
    after[1] = newton_y(ANN, GAMMA, after, d, 1)
    assert abs(newton_D(ANN, GAMMA, after) - d) <= d // 10**6


def test_swap_fee_is_mid_at_balance_and_rises_when_imbalanced():
    from blackheart.venues.tricrypto import reduction_coefficient, swap_fee
    mid, out, gamma = 3_000_000, 30_000_000, 10**15   # 0.03%, 0.3%, fee_gamma
    balanced = [10**24, 10**24, 10**24]
    assert reduction_coefficient(balanced, gamma) == WAD
    assert swap_fee(balanced, mid, out, gamma) == mid
    imbalanced = [10**24, 2 * 10**24, 5 * 10**24]
    f_imb = reduction_coefficient(imbalanced, gamma)
    assert f_imb < WAD
    assert mid < swap_fee(imbalanced, mid, out, gamma) < out


def test_the_oracle_caps_a_single_block_price_spike():
    from blackheart.venues.tricrypto import price_oracle
    ps = 2000 * WAD
    po = 2000 * WAD
    spiked = price_oracle(10 * ps, ps, po, tdiff=600, ma_time=600)
    assert po < spiked <= 2 * ps + 1          # moved up, but never past 2x price_scale
    # an un-capped oracle would jump toward 10x; the cap holds it at 2x
    uncapped = (10 * ps * (WAD - 367879441171442321) + po * 367879441171442321) // WAD
    assert spiked < uncapped


def test_the_oracle_converges_to_the_capped_price():
    from blackheart.venues.tricrypto import price_oracle
    ps = 2000 * WAD
    p = 2000 * WAD
    for _ in range(200):
        p = price_oracle(10 * ps, ps, p, tdiff=600, ma_time=600)
    assert abs(p - 2 * ps) <= 2 * ps // 10**6   # converges to the 2x cap
