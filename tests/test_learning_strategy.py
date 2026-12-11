"""The learning layer: a strategy model that orders work, and a measured cycle."""

from __future__ import annotations

import json

from blackheart.assurance.portfolio import PortfolioConfig, _execution_order
from blackheart.learning.cycle import run_cycle
from blackheart.learning.strategy import (
    Outcome,
    StrategyModel,
    cost_to_first_violation,
    learn,
    load_model,
    ranking_report,
    save_model,
)


def test_a_single_win_is_not_a_proven_winner():
    model = learn([Outcome("random", "t", True, 1)])
    assert model.trained
    assert 0.5 < model.entries["random"].success_rate < 1.0


def test_the_ranking_keeps_every_strategy_and_puts_blind_ones_last():
    names = ("a", "b", "c")
    model = learn([Outcome("c", "t", True, 5), Outcome("b", "t", False, 1)])
    ordered = model.rank(names)
    assert sorted(ordered) == sorted(names)
    assert ordered == ["c", "b", "a"]


def test_a_cheap_blind_strategy_never_outranks_a_reliable_one():
    model = learn([
        Outcome("cheap", "t", False, 1),
        Outcome("cheap", "t", False, 1),
        Outcome("reliable", "t", True, 10_000),
    ])
    assert model.rank(("cheap", "reliable")) == ["reliable", "cheap"]


def test_an_empty_model_is_untrained_and_the_order_is_unchanged():
    model = StrategyModel()
    assert not model.trained
    report = ranking_report(model, ("oracles", "exhaustive"))
    assert report["after"] == report["before"]
    assert report["changed"] is False


def test_a_corrupt_model_file_is_untrained_not_guessed(tmp_path):
    path = tmp_path / "model.json"
    path.write_text("{not json")
    assert not load_model(path).trained


def test_the_model_round_trips(tmp_path):
    model = learn([Outcome("exhaustive", "vulnerable", True, 42)])
    path = save_model(tmp_path / "m.json", model)
    loaded = load_model(path)
    assert loaded.digest == model.digest
    assert loaded.entries["exhaustive"].wins == 1


def test_cost_to_first_violation_counts_the_blind_work_before_the_finder():
    outcomes = [
        Outcome("a", "t", False, 100),
        Outcome("b", "t", True, 5),
    ]
    assert cost_to_first_violation(("a", "b"), outcomes) == 100
    assert cost_to_first_violation(("b", "a"), outcomes) == 0
    # a miss is a miss, never a zero cost
    assert cost_to_first_violation(("a",), outcomes) is None


def test_the_execution_order_appends_configured_strategies_it_does_not_name():
    config = PortfolioConfig(strategies=("a", "b", "c"), strategy_order=("c", "zz"))
    assert _execution_order(config) == ["c", "a", "b"]


def test_a_cycle_improves_or_says_it_did_not(tmp_path):
    result = run_cycle(
        "vulnerable", model_path=tmp_path / "model.json",
        depth=4, max_sequences=200_000,
    )
    payload = result.to_dict()
    assert payload["verdict"] in {"IMPROVED", "UNCHANGED", "REGRESSED", "UNTRAINED"}
    # A permutation, never a shorter list: learning may not drop work.
    assert sorted(payload["after_order"]) == sorted(payload["before_order"])
    assert set(payload["after_found"]) <= set(payload["before_found"])
    if payload["verdict"] == "IMPROVED":
        assert payload["after_cost_to_first_violation"] < payload["before_cost_to_first_violation"]
    assert (tmp_path / "model.json").exists()
    saved = json.loads((tmp_path / "model.json").read_text())
    assert saved["observations"] >= 1


def test_a_cycle_without_a_violation_claims_nothing(tmp_path):
    result = run_cycle(
        "vulnerable", model_path=tmp_path / "model.json",
        depth=1, max_sequences=50,
    )
    payload = result.to_dict()
    # Whatever the budget reached, an improvement is only claimed when a
    # violation exists on both sides and the learned order reached it sooner.
    assert payload["verdict"] in {"IMPROVED", "UNCHANGED", "REGRESSED", "UNTRAINED"}
    if not payload["before_found"]:
        assert payload["verdict"] != "IMPROVED"
