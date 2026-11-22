"""Market and ordering models measure profit instead of assuming it."""

from __future__ import annotations

from blackheart.value.market import (
    ConstantProductPool,
    GasCost,
    LiquidationEconomics,
    NetProfit,
    bribe_for,
    simulate_sandwich,
)


def test_a_constant_product_swap_is_deterministic():
    pool = ConstantProductPool(1_000_000, 2_000_000, fee_bps=0)
    assert pool.amount_out(1_000) == 1_998  # integer floor
    out = pool.swap_in(1_000)
    assert out == 1_998
    assert pool.reserve_in == 1_001_000
    assert pool.reserve_out == 1_998_002


def test_a_sandwich_measures_victim_loss_and_does_not_invent_profit():
    pool = ConstantProductPool(10**18, 10**18, fee_bps=0)
    result = simulate_sandwich(pool, victim_amount_in=10**17,
                              attacker_amount_in=10**16)
    assert result.victim_loss > 0
    assert result.gross_profit > 0
    assert result.profitable


def test_liquidation_bonus_can_be_profitable_after_gas():
    ecom = LiquidationEconomics(
        collateral_value_wei=1_000, debt_wei=900, bonus_bps=800,
        gas=GasCost(gas_units=10, gas_price_wei=1),
    )
    assert ecom.gross_wei == 180
    assert ecom.net.net_wei == 170
    assert ecom.net.profitable


def test_gas_and_bribe_are_subtracted_from_gross():
    net = NetProfit(gross_wei=1_000, gas_wei=100, bribe_wei=bribe_for(1_000, 500))
    assert net.net_wei == 850
    assert net.profitable
