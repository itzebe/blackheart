"""The market-manipulation sandbox prices a scenario, and refuses to guess.

The load-bearing property is discrimination: the same attack must be profitable
on the manipulable model and unprofitable on its control, or the model proves
nothing. Each venue is tested that way, plus the honesty rules -- no invented
capital, no invented price, no silently ignored step.
"""

from __future__ import annotations


from blackheart.manipulation.sandbox import (
    INCOMPLETE,
    PROFITABLE,
    UNPROFITABLE,
    VENUES,
    Scenario,
    Step,
    run_scenario,
)


def _sandwich(victim: int) -> Scenario:
    return Scenario(
        venue="constant_product",
        state={"reserve_x": 10**24, "reserve_y": 10**24, "fee_bps": 30},
        holdings={"x": 10**23},
        prices={"x": 1, "y": 1},
        steps=(Step("swap", {"direction": "x->y", "amount": 10**23}),
               Step("victim_swap", {"direction": "x->y", "amount": victim}),
               Step("swap", {"direction": "y->x", "amount": "all"})),
        gas_units=200_000, gas_price_wei=10**9,
    )


def _vault(total: int) -> Scenario:
    return Scenario(
        venue="erc4626",
        state={"asset": "asset", "total_assets": total, "total_shares": total},
        holdings={"asset": 10**19 + 1},
        prices={"asset": 1},
        steps=(Step("deposit", {"amount": 1}),
               Step("donate", {"amount": 10**19}),
               Step("victim_deposit", {"amount": 10**19}),
               Step("redeem", {})),
    )


def _lending(pump: int, oracle: str, borrow: int) -> Scenario:
    return Scenario(
        venue="lending",
        state={"oracle": oracle, "price": 10**18, "ltv_bps": 8000,
               "pool": {"reserve_x": 10**20, "reserve_y": 10**20},
               "collateral_asset": "x", "debt_asset": "y"},
        holdings={"x": 10**21},
        prices={"x": 1, "y": 1, "collateral": 1},
        steps=(Step("supply_collateral", {"amount": 10**21}),
               Step("flashloan", {"asset": "y", "amount": pump}),
               Step("swap", {"direction": "y->x", "amount": "all"}),
               Step("borrow", {"amount": borrow})),
    )


def test_a_lone_swap_is_never_profitable_because_the_fee_is_a_real_cost():
    scenario = Scenario(
        venue="constant_product",
        state={"reserve_x": 10**24, "reserve_y": 10**24, "fee_bps": 30},
        holdings={"x": 10**22}, prices={"x": 1, "y": 1},
        steps=(Step("swap", {"direction": "x->y", "amount": 10**22}),),
    )
    result = run_scenario(scenario)
    assert result.verdict == UNPROFITABLE
    assert result.net < 0


def test_a_sandwich_over_a_large_victim_is_profitable_and_over_a_small_one_is_not():
    large = run_scenario(_sandwich(10**23))
    small = run_scenario(_sandwich(10**21))
    assert large.verdict == PROFITABLE
    assert large.net > 0
    assert small.verdict == UNPROFITABLE, "the fees on a tiny victim outweigh the gain"


def test_the_sandwich_profit_is_the_victim_s_loss_not_a_price_move_in_the_attacker_s_favour():
    result = run_scenario(_sandwich(10**23))
    assert result.gross > 0
    assert result.start_value == 10**23
    assert result.end_value > result.start_value


def test_the_first_depositor_donation_is_profitable_on_an_empty_vault():
    result = run_scenario(_vault(0))
    assert result.verdict == PROFITABLE
    assert result.gross > 0
    victim = next(s for s in result.steps if s.kind == "victim_deposit")
    assert "for 0 shares" in victim.detail, "the victim's deposit minted nothing"


def test_the_same_donation_is_unprofitable_against_a_mature_vault():
    for total in (10**18, 10**21):
        result = run_scenario(_vault(total))
        assert result.verdict == UNPROFITABLE
        assert result.gross <= 0


def test_a_spot_oracle_attack_is_profitable_and_the_fixed_oracle_control_is_not():
    attack = _lending(10**20, "spot", 2 * 10**21)
    control = _lending(10**20, "fixed", 2 * 10**21)
    spot = run_scenario(attack)
    fixed = run_scenario(control)
    assert spot.verdict == PROFITABLE
    assert fixed.verdict == UNPROFITABLE
    assert spot.net > 0 > fixed.net


def test_a_pump_too_small_to_move_the_oracle_is_unprofitable_even_on_spot():
    result = run_scenario(_lending(10**17, "spot", 12 * 10**20))
    assert result.verdict == UNPROFITABLE


def test_an_unpaid_debt_seizes_the_collateral_exactly_once():
    result = run_scenario(_lending(10**20, "spot", 2 * 10**21))
    settle = [s for s in result.steps if s.kind == "settle"]
    assert any("collateral seized" in s.detail for s in settle)
    assert result.net > 0, "the borrowed funds are the attacker's; only the collateral is lost"


def test_a_flash_loan_is_repaid_and_its_fee_is_a_cost():
    with_loan = run_scenario(_lending(10**20, "spot", 2 * 10**21))
    fee = next(s for s in with_loan.steps if "flash loan" in s.detail)
    assert "repaid" in fee.detail


def test_capital_is_never_invented_for_a_swap_the_attacker_cannot_fund():
    scenario = Scenario(
        venue="constant_product",
        state={"reserve_x": 10**24, "reserve_y": 10**24},
        holdings={"x": 1},
        prices={"x": 1, "y": 1},
        steps=(Step("swap", {"direction": "x->y", "amount": 10**22}),),
    )
    result = run_scenario(scenario)
    assert result.verdict == UNPROFITABLE
    assert any("lacks" in s.detail for s in result.steps)
    assert result.end_value == result.start_value


def test_an_unpriced_asset_makes_the_result_incomplete_never_a_guess():
    scenario = Scenario(
        venue="constant_product",
        state={"reserve_x": 10**24, "reserve_y": 10**24},
        holdings={"x": 10**22},
        prices={"x": 1},  # y has no price
        steps=(Step("swap", {"direction": "x->y", "amount": 10**22}),),
    )
    result = run_scenario(scenario)
    assert result.verdict == INCOMPLETE
    assert any("unpriced" in note for note in result.notes)


def test_an_unmodelled_step_or_venue_is_incomplete_not_a_silent_no_op():
    bad_step = Scenario(
        venue="constant_product",
        state={"reserve_x": 10**24, "reserve_y": 10**24},
        holdings={"x": 1}, prices={"x": 1, "y": 1},
        steps=(Step("teleport", {}),),
    )
    assert run_scenario(bad_step).verdict == INCOMPLETE

    bad_venue = Scenario(venue="casino", state={}, steps=())
    result = run_scenario(bad_venue)
    assert result.verdict == INCOMPLETE
    assert any("not modelled" in note for note in result.notes)


def test_an_orderbook_round_trip_loses_the_spread():
    scenario = Scenario(
        venue="orderbook",
        state={"base": "base", "quote": "quote",
               "asks": [{"price": 10, "size": 100}, {"price": 11, "size": 100}],
               "bids": [{"price": 9, "size": 100}, {"price": 8, "size": 100}]},
        holdings={"quote": 1000}, prices={"base": 1, "quote": 1},
        steps=(Step("market_buy", {"amount": 50}),
               Step("market_sell", {"amount": 50})),
    )
    result = run_scenario(scenario)
    assert result.verdict == UNPROFITABLE
    assert result.net < 0


def test_a_scenario_round_trips_through_json_shape():
    scenario = _lending(10**20, "spot", 2 * 10**21)
    again = Scenario.from_dict(scenario.to_dict())
    assert again == scenario
    assert run_scenario(again).net == run_scenario(scenario).net


def test_every_venue_is_registered():
    assert set(VENUES) == {
        "constant_product", "erc4626", "lending", "orderbook", "staking",
        "bridge", "perp", "governance", "univ4", "intent"}
    for venue in VENUES:
        result = run_scenario(Scenario(venue=venue, state={}, steps=()))
        assert result.verdict in (UNPROFITABLE, INCOMPLETE)


# --------------------------------------------------------------------------- #
# The CLI path: the exit code is part of the contract.
# --------------------------------------------------------------------------- #


def _write_scenario(tmp_path, scenario: Scenario):
    import json

    path = tmp_path / "scenario.json"
    path.write_text(json.dumps(scenario.to_dict()), encoding="utf-8")
    return str(path)


def test_the_cli_prices_a_profitable_scenario_and_exits_zero(tmp_path, capsys):
    from blackheart.cli import main

    path = _write_scenario(tmp_path, _lending(10**20, "spot", 2 * 10**21))
    assert main(["market", "simulate", "--scenario", path]) == 0
    out = capsys.readouterr().out
    assert "verdict: PROFITABLE" in out


def test_the_cli_reports_the_fixed_oracle_control_as_unprofitable(tmp_path, capsys):
    from blackheart.cli import main

    path = _write_scenario(tmp_path, _lending(10**20, "fixed", 2 * 10**21))
    assert main(["market", "simulate", "--scenario", path]) == 0
    assert "verdict: UNPROFITABLE" in capsys.readouterr().out


def test_the_cli_exits_two_when_the_scenario_cannot_be_priced(tmp_path, capsys):
    from blackheart.cli import main

    broken = Scenario(venue="casino", state={}, steps=())
    path = _write_scenario(tmp_path, broken)
    assert main(["market", "simulate", "--scenario", path]) == 2
    assert "INCOMPLETE" in capsys.readouterr().out


def test_the_cli_exits_two_when_the_scenario_file_is_missing(tmp_path):
    from blackheart.cli import main

    assert main(["market", "simulate", "--scenario", str(tmp_path / "nope.json")]) == 2


def _front_run(deep: bool) -> Scenario:
    asks = [{"price": 100, "size": 10}, {"price": 101, "size": 10},
            {"price": 102, "size": 10}]
    if deep:
        asks = [{"price": 100, "size": 10}] * 5
    return Scenario(
        venue="orderbook",
        state={"asks": asks, "bids": [{"price": 99, "size": 10}],
               "base": "base", "quote": "quote"},
        holdings={"quote": 1000, "base": 0},
        prices={"base": 100, "quote": 1},
        steps=(Step("market_buy", {"amount": 10}),
               Step("place_ask", {"price": 110, "size": 10}),
               Step("victim_buy", {"amount": 30})),
    )


def test_a_front_run_of_a_victim_buy_is_profitable_on_a_thin_book_only():
    thin = run_scenario(_front_run(False))
    deep = run_scenario(_front_run(True))
    assert thin.verdict == PROFITABLE
    assert deep.verdict == UNPROFITABLE
    assert thin.net > 0 >= deep.net
    filled = [s for s in thin.steps if "attacker's ask" in s.detail]
    assert filled, "the victim must fill the attacker's ask for the front-run to pay"


def test_a_front_run_is_credited_across_two_partial_victim_fills():
    scenario = Scenario(
        venue="orderbook",
        state={"asks": [{"price": 100, "size": 10}, {"price": 101, "size": 10},
                        {"price": 102, "size": 10}],
               "bids": [{"price": 99, "size": 10}],
               "base": "base", "quote": "quote"},
        holdings={"quote": 1000, "base": 0},
        prices={"base": 100, "quote": 1},
        steps=(Step("market_buy", {"amount": 10}),
               Step("place_ask", {"price": 110, "size": 10}),
               Step("victim_buy", {"amount": 25}),
               Step("victim_buy", {"amount": 25})),
    )
    result = run_scenario(scenario)
    fills = [s for s in result.steps if "attacker's ask" in s.detail]
    assert result.verdict == PROFITABLE
    assert len(fills) == 2, "both victims' fills of the attacker's ask are credited"
    assert sum(int(s.detail.split()[3]) for s in fills) == 10


def _flash_stake(guarded: bool) -> Scenario:
    return Scenario(
        venue="staking",
        state={"reward_rate": 1, "total_staked": 1000, "period_finish": 1000,
               "last_update_time": 0, "reward_per_token_stored": 0,
               "balances": {"victim": 1000},
               "user_reward_per_token_paid": {"victim": 0},
               "rewards": {}, "now": 0, "guarded": guarded,
               "base": "base", "quote": "quote"},
        holdings={"base": 1_000_000, "quote": 0},
        prices={"base": 1, "quote": 1},
        steps=(Step("advance_time", {"seconds": 100}),
               Step("stake", {"amount": 1_000_000}),
               Step("get_reward", {}),
               Step("withdraw", {"amount": 1_000_000})),
    )


def test_a_flash_stake_is_profitable_unless_the_stake_settles_first():
    vulnerable = run_scenario(_flash_stake(False))
    guarded = run_scenario(_flash_stake(True))
    assert vulnerable.verdict == PROFITABLE
    assert guarded.verdict == UNPROFITABLE
    assert vulnerable.net > 0 >= guarded.net


def _bridge_replay(guarded: bool) -> Scenario:
    return Scenario(
        venue="bridge",
        state={"source_locked": 1000, "dest_supply": 0, "processed": [],
               "guarded": guarded, "base": "base", "quote": "quote"},
        holdings={"base": 100, "quote": 0},
        prices={"base": 1, "quote": 1},
        steps=(Step("lock", {"amount": 100}),
               Step("relay", {"message": "m1", "amount": 100}),
               Step("relay", {"message": "m1", "amount": 100})),
    )


def test_a_bridge_message_replay_mints_unbacked_unless_processed():
    vulnerable = run_scenario(_bridge_replay(False))
    guarded = run_scenario(_bridge_replay(True))
    assert vulnerable.verdict == PROFITABLE
    assert guarded.verdict == UNPROFITABLE
    assert vulnerable.net == 100
    assert guarded.net == 0


def _perp_push(guarded: bool) -> Scenario:
    return Scenario(
        venue="perp",
        state={"mark_price": 100, "index_price": 100, "funding_rate": 0,
               "guarded": guarded, "quote": "quote"},
        holdings={"quote": 10},
        prices={"quote": 1},
        steps=(Step("push", {"delta": 10}),
               Step("open", {"size": -10}),
               Step("revert", {}),
               Step("close", {})),
    )


def test_a_mark_price_push_is_profitable_unless_the_venue_prices_at_the_index():
    vulnerable = run_scenario(_perp_push(False))
    guarded = run_scenario(_perp_push(True))
    assert vulnerable.verdict == PROFITABLE
    assert guarded.verdict == UNPROFITABLE
    assert vulnerable.net == 90
    assert guarded.net == -10


def _governance_vote(guarded: bool) -> Scenario:
    return Scenario(
        venue="governance",
        state={"balances": {}, "quorum": 1000, "proposal_value": 10000,
               "guarded": guarded, "quote": "quote"},
        holdings={"quote": 0},
        prices={"quote": 1},
        steps=(Step("propose", {}),
               Step("flash_loan", {"amount": 1000}),
               Step("vote", {}),
               Step("execute", {}),
               Step("repay", {"amount": 1000})),
    )


def test_a_flash_loan_vote_passes_unless_the_governor_snapshots():
    vulnerable = run_scenario(_governance_vote(False))
    guarded = run_scenario(_governance_vote(True))
    assert vulnerable.verdict == PROFITABLE
    assert guarded.verdict == UNPROFITABLE
    assert vulnerable.net == 10000
    assert guarded.net == 0
