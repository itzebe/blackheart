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


def test_lending_curve_is_utilization_driven():
    from blackheart.value.market import LendingCurve
    curve = LendingCurve(total_supply=1000, total_borrow=800, base_rate_bps=100,
                         slope_bps=9000)
    assert curve.utilization_bps == 8000
    assert curve.borrow_rate_bps == 7300
    assert curve.supply_rate_bps < curve.borrow_rate_bps


def test_order_book_walks_levels_and_reports_partial_fills():
    from blackheart.value.market import Level, OrderBook
    book = OrderBook(asks=[Level(110, 5), Level(100, 5)], bids=[Level(90, 10)])
    fill = book.buy(8)
    assert fill.filled == 8
    assert fill.notional == 5 * 100 + 3 * 110
    assert fill.average_price == fill.notional / 8
    assert book.buy(100).filled == 2


def test_order_book_sandwich_is_honest_about_the_spread():
    from blackheart.value.market import Level, OrderBook, simulate_orderbook_sandwich
    book = OrderBook(asks=[Level(100, 5), Level(110, 5), Level(120, 10)],
                     bids=[Level(95, 10), Level(90, 10)])
    result = simulate_orderbook_sandwich(book, victim_amount_in=8, attacker_amount_in=8)
    assert result.victim_with > result.victim_without
    assert result.gross_profit < 0  # a static book has a spread; no free round trip
    assert not result.profitable


def test_best_venue_keeps_the_best_quote_and_reports_improvement():
    from blackheart.value.market import VenueQuote, best_venue
    choice = best_venue([VenueQuote("a", 100), VenueQuote("b", 130),
                         VenueQuote("c", 90)])
    assert choice.venue == "b"
    assert choice.improvement == 40
    assert best_venue([]) is None


def test_bundle_auction_prices_priority_fee_and_bribe():
    from blackheart.value.market import BundleAuction
    auction = BundleAuction(gross_wei=1000, gas_wei=100, priority_fee_wei=50,
                            builder_bribe_wei=200, inclusion_probability_bps=5000)
    assert auction.net_wei == 650
    assert auction.expected_wei == 325
    assert auction.profitable
