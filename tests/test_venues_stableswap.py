"""The StableSwap first-depositor donation attack is defended (a model negative).

Exact integer arithmetic, transcribed from StableSwap-NG ``get_D``/``add_liquidity``.
A balanced or rebalancing victim is *rewarded* by the invariant, so the donation
backfires on the attacker. This is a proven negative, not a fork run.
"""

from __future__ import annotations

from blackheart.venues.stableswap import (
    add_liquidity_mint,
    first_depositor_donation,
    get_D,
)

E18 = 10**18
RATES = [E18, E18]


def test_get_D_of_a_balanced_pool_is_the_sum():
    assert get_D([E18, E18], 100) == 2 * E18


def test_get_D_of_an_imbalanced_pool_is_below_the_sum():
    xp = [1000 * E18, E18]
    assert get_D(xp, 100) < sum(xp)


def test_first_deposit_mints_the_invariant():
    mint, d0, d1 = add_liquidity_mint([0, 0], [E18, E18], RATES, 100, 0)
    assert mint == d1 == 2 * E18
    assert d0 == 0


def test_a_balanced_victim_deposit_backfires_on_the_attacker():
    # The donation makes the pool lopsided; the victim's balanced deposit restores
    # balance and is rewarded, so the attacker loses and the victim gains.
    outcome = first_depositor_donation(
        first_deposit=[E18, E18],
        donation_coin=0,
        donation=1000 * E18,
        victim_deposit=[1000 * E18, 1000 * E18],
        rates=RATES,
        amp=100,
        rebasing=True,
    )
    assert outcome.backfires
    assert outcome.attacker_pnl < 0
    assert outcome.victim_gain > 0


def test_a_non_rebasing_pool_ignores_the_donation_so_the_attacker_loses_it():
    # stored_balances is not credited by a bare transfer, so the donation is stuck.
    outcome = first_depositor_donation(
        first_deposit=[E18, E18],
        donation_coin=0,
        donation=1000 * E18,
        victim_deposit=[1000 * E18, 1000 * E18],
        rates=RATES,
        amp=100,
        rebasing=False,
    )
    assert outcome.attacker_pnl <= -1000 * E18


def test_only_an_imbalance_worsening_victim_is_skewed_and_that_is_slippage():
    # A victim who deposits into the already-abundant coin worsens the imbalance
    # and hands a little value to the pool -- ordinary slippage a rational victim
    # never accepts, and not a gain that depends on the attacker being present.
    outcome = first_depositor_donation(
        first_deposit=[E18, E18],
        donation_coin=0,
        donation=1000 * E18,
        victim_deposit=[1000 * E18, 0],
        rates=RATES,
        amp=100,
        rebasing=True,
    )
    assert outcome.victim_gain < 0
