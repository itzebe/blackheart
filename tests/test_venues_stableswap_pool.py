"""StableSwap-NG pool model: swap/liquidity fairness, solvency, and the MEV line.

The engine strength is that the invariant math now runs: a swap preserves D and
solvency, a round-trip loses the fee, add/remove is a round trip, and a donation
is a surplus. The only profitable attacker scenario is the sandwich -- inherent
AMM MEV (the victim's own slippage, bounded on-chain by ``_min_dy``), never a
contract bug. A clean search is "no free value in this model", never "safe".
"""

from __future__ import annotations

import pytest

from blackheart.venues.stableswap import get_D
from blackheart.venues.stableswap_pool import (
    StablePool,
    add_liquidity,
    donate,
    exchange,
    exchange_underlying,
    get_virtual_price,
    remove_liquidity,
    remove_liquidity_imbalance,
    remove_liquidity_one_coin,
    round_trip,
    sandwich,
    search,
)

E18 = 10**18


def _pool() -> StablePool:
    return StablePool(
        balances=(1_000_000 * E18, 1_000_000 * E18),
        actual=(1_000_000 * E18, 1_000_000 * E18),
        rates=(E18, E18),
        amp=100,
        fee=4_000_000,          # 0.04%
        total_supply=2_000_000 * E18,
    )


def test_a_swap_preserves_the_invariant_and_solvency():
    pool = _pool()
    dy, after = exchange(pool, 0, 1, 1000 * E18)
    assert dy > 0
    assert after.solvent()
    assert get_D(after.xp(), pool.amp) >= get_D(pool.xp(), pool.amp)


def test_a_round_trip_loses_the_fee():
    assert round_trip(_pool(), 0, 1, 1000 * E18).profit < 0


def test_add_then_remove_returns_the_deposit():
    pool = _pool()
    mint, after_add = add_liquidity(pool, (1000 * E18, 1000 * E18))
    assert mint == 2000 * E18  # balanced deposit at 1:1
    amounts, after_remove = remove_liquidity(after_add, mint)
    assert amounts == [1000 * E18, 1000 * E18]
    assert after_remove.solvent()


def test_a_donation_is_a_surplus_not_a_withdrawable_claim():
    pool = _pool()
    after = donate(pool, 0, 1000 * E18)
    # The donation raises the real balance but not the LP claim, so it is a
    # surplus, and the pool stays solvent.
    assert after.actual[0] - pool.actual[0] == 1000 * E18
    assert after.balances == pool.balances
    assert after.solvent()


def test_the_search_finds_no_free_value_in_swaps_and_never_goes_insolvent():
    results = search(_pool())
    round_trips = [r for r in results if r.scenario == "round-trip"]
    assert round_trips and all(r.profit <= 0 for r in round_trips)
    assert all(r.solvent for r in results)


def test_the_only_profitable_scenario_is_the_inherent_sandwich_mev():
    # A sandwich is positive because it captures the victim's slippage -- inherent
    # to every AMM and bounded on-chain by the victim's `_min_dy`, not a bug.
    assert sandwich(_pool(), 0, 1, 1000 * E18, 1000 * E18).profit > 0


def test_remove_one_coin_pays_an_imbalance_fee_and_stays_solvent():
    # A balanced 2000-token position withdrawn as a single coin is an imbalanced
    # withdrawal: it pays the fee (dy < 2000) and the pool stays solvent.
    pool = _pool()
    mint, after_add = add_liquidity(pool, (1000 * E18, 1000 * E18))
    dy, after = remove_liquidity_one_coin(after_add, mint, 0)
    assert 1990 * E18 < dy < 2000 * E18
    assert after.solvent()


def test_imbalanced_withdrawal_is_solvent_and_burns_lp():
    pool = _pool()
    burn, after = remove_liquidity_imbalance(
        pool, (100_000 * E18, 0), max_burn=200_000 * E18)
    assert after.solvent()
    assert burn > 0
    assert get_D(after.xp(), after.amp) < get_D(pool.xp(), pool.amp)


def test_imbalanced_withdrawal_costs_more_lp_than_a_balanced_one():
    pool = _pool()
    burn_bal, _ = remove_liquidity_imbalance(
        pool, (50_000 * E18, 50_000 * E18), max_burn=200_000 * E18)
    burn_imb, _ = remove_liquidity_imbalance(
        pool, (100_000 * E18, 0), max_burn=200_000 * E18)
    assert burn_imb > burn_bal            # same value out, more LP burned: the imbalance fee


def test_imbalanced_withdrawal_beyond_the_balance_is_refused():
    pool = _pool()
    with pytest.raises(ValueError):
        remove_liquidity_imbalance(pool, (2_000_000 * E18, 0), max_burn=10**30)


def _meta_base():
    base = StablePool(
        balances=(1_000_000 * E18,) * 3, actual=(1_000_000 * E18,) * 3,
        rates=(E18,) * 3, amp=100, fee=4_000_000, total_supply=3_000_000 * E18)
    meta = StablePool(
        balances=(3_000_000 * E18, 1_000_000 * E18),
        actual=(3_000_000 * E18, 1_000_000 * E18),
        rates=(get_virtual_price(base), E18), amp=100, fee=4_000_000,
        total_supply=4_000_000 * E18)
    return meta, base


def test_underlying_round_trip_loses_the_fee():
    meta, base = _meta_base()
    dy, meta2, base2 = exchange_underlying(meta, base, 0, 3, 10_000 * E18)
    assert dy > 0
    back, _, _ = exchange_underlying(meta2, base2, 3, 0, dy)
    assert back < 10_000 * E18       # the round trip loses the fee


def test_a_base_pool_donation_does_not_raise_a_meta_swap_output():
    meta, base = _meta_base()
    dy0, _, _ = exchange_underlying(meta, base, 3, 0, 10_000 * E18)
    donated = donate(base, 0, 100_000 * E18)   # inflates the base LP virtual price
    dy1, _, _ = exchange_underlying(meta, donated, 3, 0, 10_000 * E18)
    assert dy1 <= dy0               # the donation benefits LPs, not the swapper
