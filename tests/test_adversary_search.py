"""Adversary-conditioned search: a profile changes what the search can reach.

The load-bearing claims are that a one-transaction actor is restricted to its own
operations (it cannot compose another actor's separate transaction), that it can
still bundle several of its own operations (a flash loan), that the same target
yields different, profile-appropriate witness sets, and that every witness
reproduces on a fresh state.
"""

import json

import pytest

from blackheart.adversary import (
    PROFILES,
    conditioned_depth,
    conditioning_for,
    profile,
    replay,
    search_for_profile,
)
from blackheart.cli import main
from blackheart.invariants.registry import make_target


# --------------------------------------------------------------------------- #
# The derived budget
# --------------------------------------------------------------------------- #

def test_conditioned_depth_is_a_patience_bound():
    # A one-transaction actor can still bundle a few own-operations (a flash
    # loan), so the base is 3, not 1. Long dwell adds a two-step window.
    assert conditioned_depth(PROFILES["opportunist"]) == 3
    assert conditioned_depth(PROFILES["organized"]) == 3
    assert conditioned_depth(PROFILES["state-grade"]) == 5


def test_strategy_label_follows_the_profile():
    assert conditioning_for(PROFILES["opportunist"]).strategy == "atomic-bundle"
    assert conditioning_for(PROFILES["organized"]).strategy == "state-dependent"
    assert conditioning_for(PROFILES["state-grade"]).strategy == "long-horizon"


def test_only_a_patient_actor_may_cross_transaction_boundaries():
    opportunist = conditioning_for(PROFILES["opportunist"])
    assert opportunist.cross_actor is False
    assert opportunist.actor_filter == ("attacker",)
    assert opportunist.trigger_aware is False

    organized = conditioning_for(PROFILES["organized"])
    assert organized.cross_actor is True
    assert organized.actor_filter == ()
    assert organized.trigger_aware is True


def test_operator_depth_override_is_recorded_but_not_the_scope():
    cond = conditioning_for(PROFILES["opportunist"], depth=4)
    assert cond.max_depth == 4
    # The override changes length, not the one-transaction scope.
    assert cond.actor_filter == ("attacker",)
    assert cond.cross_actor is False
    assert any("overrode" in reason for reason in cond.reasons)


def test_the_transaction_boundary_is_documented():
    cond = conditioning_for(PROFILES["opportunist"])
    assert any("transaction" in reason for reason in cond.reasons)


# --------------------------------------------------------------------------- #
# The same target, different profile-appropriate witness sets
# --------------------------------------------------------------------------- #

def test_atomic_actor_alphabet_contains_only_its_own_operations():
    result = search_for_profile(make_target("sandwich-slippage"),
                                profile("opportunist"))
    actors = {entry["actor"] for entry in result.certificate.alphabet}
    assert actors == {"attacker"}


def test_cross_actor_alphabet_includes_other_actors():
    result = search_for_profile(make_target("sandwich-slippage"),
                                profile("organized"))
    actors = {entry["actor"] for entry in result.certificate.alphabet}
    assert actors == {"attacker", "victim"}


def test_atomic_actor_misses_a_cross_transaction_sandwich():
    # ``sandwich-slippage`` breaks only when the attacker front-runs and the
    # victim's trade then executes at the worse price: two steps by different
    # actors, which is two transactions. The flash-only, zero-dwell actor cannot
    # reach it.
    result = search_for_profile(make_target("sandwich-slippage"),
                                profile("opportunist"))
    assert result.conditioning.max_depth == 3
    assert result.conditioning.cross_actor is False
    assert [w for w in result.witnesses if w.reachable_by_attacker] == []


def test_atomic_actor_finds_a_multi_step_flash_loan():
    # The flip side of the restriction: a flash loan is several of the attacker's
    # *own* operations in one transaction, so the one-transaction actor must find
    # it. ``borrow -> vote -> execute`` is exactly that bundle.
    result = search_for_profile(make_target("flashloan-governance"),
                                profile("opportunist"))
    reachable = [w for w in result.witnesses if w.reachable_by_attacker]
    assert any(w.invariant_id == "no-pass-without-snapshot-power"
               and w.length == 3 for w in reachable)


def test_funded_actor_finds_the_sandwich():
    result = search_for_profile(make_target("sandwich-slippage"),
                                profile("organized"))
    reachable = [w for w in result.witnesses if w.reachable_by_attacker]
    assert any(w.invariant_id == "victim-slippage-protected" and w.length == 2
               for w in reachable)


def test_the_witness_sets_differ_between_profiles():
    target = "sandwich-slippage"
    opportunist = search_for_profile(make_target(target), profile("opportunist"))
    organized = search_for_profile(make_target(target), profile("organized"))
    assert {w.invariant_id for w in opportunist.witnesses} != \
        {w.invariant_id for w in organized.witnesses}
    assert organized.witnesses


def test_a_longer_horizon_can_only_add_witnesses():
    # A deeper bound is a superset of a shallower one on the same alphabet: it
    # cannot lose a counterexample the shallower search already found.
    target = "sandwich-slippage"
    organized = search_for_profile(make_target(target), profile("organized"))
    state_grade = search_for_profile(make_target(target), profile("state-grade"))
    short = {(w.invariant_id, w.length) for w in organized.witnesses}
    deep = {(w.invariant_id, w.length) for w in state_grade.witnesses}
    assert short <= deep


# --------------------------------------------------------------------------- #
# Every witness reproduces
# --------------------------------------------------------------------------- #

def test_every_witness_reproduces_on_a_fresh_state():
    result = search_for_profile(make_target("sandwich-slippage"),
                                profile("organized"))
    assert result.witnesses
    assert result.reproducible
    for witness in result.witnesses:
        broke, error = replay(make_target("sandwich-slippage"),
                              witness.sequence, witness.invariant_id)
        assert broke, (witness.invariant_id, error)


def test_replay_rejects_an_unknown_invariant():
    broke, error = replay(make_target("sandwich-slippage"), [], "no-such-invariant")
    assert broke is False
    assert "not declared" in error


def test_guarded_twin_is_clean_under_the_same_conditioning():
    result = search_for_profile(make_target("sandwich-guarded"), profile("organized"))
    assert [w for w in result.witnesses if w.reachable_by_attacker] == []


# --------------------------------------------------------------------------- #
# The result carries its conditioning and its bound
# --------------------------------------------------------------------------- #

def test_result_records_conditioning_and_reproducibility():
    result = search_for_profile(make_target("sandwich-slippage"),
                                profile("organized"))
    payload = result.to_dict()
    assert payload["conditioning"]["max_depth"] == 3
    assert payload["conditioning"]["strategy"] == "state-dependent"
    assert payload["conditioning"]["cross_actor"] is True
    assert payload["conditioning"]["actor_filter"] == []
    assert payload["reproducible"] is True
    assert payload["certificate"]["max_depth"] == 3


def test_a_clean_search_is_not_reported_as_safe():
    result = search_for_profile(make_target("sandwich-guarded"), profile("opportunist"))
    text = result.summary()
    assert "not 'safe'" in text or "not found within budget" in text


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def test_cli_search_json(capsys):
    assert main(["adversary", "search", "--profile", "organized",
                 "--target", "sandwich-slippage", "--no-price", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["conditioning"]["profile"] == "organized"
    assert payload["conditioning"]["max_depth"] == 3
    assert payload["conditioning"]["cross_actor"] is True
    assert payload["reproducible"] is True
    assert any(w["invariant_id"] == "victim-slippage-protected"
               for w in payload["witnesses"])


def test_cli_search_rejects_an_unknown_target():
    with pytest.raises(SystemExit):
        main(["adversary", "search", "--profile", "organized",
              "--target", "not-a-target"])
