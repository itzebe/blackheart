"""Tests for rounding-fee-ceil, settlement-refund-replay and approve-race.

Same non-vacuity discipline as every other pair: the vulnerable target yields an
attacker-reachable invariant violation and the guarded target yields none,
differing in exactly one control.
"""

from __future__ import annotations

from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.coverage import coverage_report
from blackheart.invariants.order_targets import (
    ApproveRace,
    GuardedApproveRace,
    GuardedRefundReplay,
    GuardedRoundedDownFee,
    RefundReplay,
    RoundedDownFee,
)
from blackheart.invariants.registry import DIFFERENTIAL_PAIRS, make_target


def _run(cls, runs=500, steps=10):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


def test_rounded_down_fee_is_exploitable_and_guarded_is_not():
    vuln = _run(RoundedDownFee)
    guard = _run(GuardedRoundedDownFee)
    assert vuln.failures, "a fee that floors to zero must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "fee-covers-ceiling" for f in vuln.failures)
    assert guard.failures == [], "a ceiling fee must collect the true amount"


def test_refund_replay_is_exploitable_and_guarded_is_not():
    vuln = _run(RefundReplay)
    guard = _run(GuardedRefundReplay)
    assert vuln.failures, "a refund with no idempotency check must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "refund-not-exceeded" for f in vuln.failures)
    assert guard.failures == [], "an idempotency check must block the replay"


def test_approve_race_is_exploitable_and_guarded_is_not():
    vuln = _run(ApproveRace)
    guard = _run(GuardedApproveRace)
    assert vuln.failures, "front-running an allowance reduction must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "spent-within-approval" for f in vuln.failures)
    assert guard.failures == [], "refusing to reduce after a spend must stop the race"


def test_each_pair_differs_only_in_the_control():
    assert RoundedDownFee()._fee(RoundedDownFee().reset(), 99) == 0
    assert GuardedRoundedDownFee()._fee(GuardedRoundedDownFee().reset(), 99) == 1
    st = RefundReplay().reset()
    st.refunds = 1
    assert RefundReplay()._may_refund(st) is True
    assert GuardedRefundReplay()._may_refund(st) is False
    st2 = ApproveRace().reset()
    st2.spent = 100
    assert ApproveRace()._may_reduce(st2) is True
    assert GuardedApproveRace()._may_reduce(st2) is False


def test_pairs_are_registered_and_in_the_differential_catalogue():
    for name, cls in [
        ("rounding-fee-ceil", RoundedDownFee),
        ("settlement-refund-replay", RefundReplay),
        ("approve-race", ApproveRace),
    ]:
        assert isinstance(make_target(name), cls)
    named = {(v, g) for v, g, _ in DIFFERENTIAL_PAIRS}
    for pair in [
        ("rounding-fee-ceil", "rounding-fee-ceil-guarded"),
        ("settlement-refund-replay", "settlement-refund-replay-guarded"),
        ("approve-race", "approve-race-guarded"),
    ]:
        assert pair in named, f"{pair} is registered but not in DIFFERENTIAL_PAIRS"


def test_categories_list_the_mapped_new_pairs():
    cov = {c.category: c for c in coverage_report()}
    assert "rounding-fee-ceil" in cov["rounding-precision"].targets
    assert "approve-race" in cov["ordering-timing"].targets
