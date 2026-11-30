"""Tests for timing-cliff, arbitrary-call and outcome-losing-side-payout.

Same non-vacuity discipline as every other pair: the vulnerable target yields an
attacker-reachable invariant violation and the guarded target yields none,
differing in exactly one control.
"""

from __future__ import annotations

from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.coverage import coverage_report
from blackheart.invariants.payout_targets import (
    ArbitraryCall,
    ClaimBeforeCliff,
    GuardedArbitraryCall,
    GuardedClaimBeforeCliff,
    GuardedLosingSidePayout,
    LosingSidePayout,
)
from blackheart.invariants.registry import DIFFERENTIAL_PAIRS, make_target


def _run(cls, runs=500, steps=10):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


def test_claim_before_cliff_is_exploitable_and_guarded_is_not():
    vuln = _run(ClaimBeforeCliff)
    guard = _run(GuardedClaimBeforeCliff)
    assert vuln.failures, "claiming before the vesting cliff must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "no-claim-before-cliff" for f in vuln.failures)
    assert guard.failures == [], "requiring the cliff must block the early claim"


def test_arbitrary_call_is_exploitable_and_guarded_is_not():
    vuln = _run(ArbitraryCall)
    guard = _run(GuardedArbitraryCall)
    assert vuln.failures, "calling a caller-supplied target must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "attacker-cannot-drain-vault" for f in vuln.failures)
    assert guard.failures == [], "an allowlist must stop the drain"


def test_losing_side_payout_is_exploitable_and_guarded_is_not():
    vuln = _run(LosingSidePayout)
    guard = _run(GuardedLosingSidePayout)
    assert vuln.failures, "paying the losing side must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "losing-side-not-paid" for f in vuln.failures)
    assert guard.failures == [], "checking the winning outcome must block the payout"


def test_each_pair_differs_only_in_the_control():
    st = ClaimBeforeCliff().reset()
    assert ClaimBeforeCliff()._may_claim(st) is True
    assert GuardedClaimBeforeCliff()._may_claim(st) is False
    assert ArbitraryCall()._may_call(ArbitraryCall().reset(), 1) is True
    assert GuardedArbitraryCall()._may_call(GuardedArbitraryCall().reset(), 1) is False
    assert LosingSidePayout()._pays(LosingSidePayout().reset()) is True
    assert GuardedLosingSidePayout()._pays(GuardedLosingSidePayout().reset()) is False


def test_pairs_are_registered_and_in_the_differential_catalogue():
    for name, cls in [
        ("timing-cliff", ClaimBeforeCliff),
        ("arbitrary-call", ArbitraryCall),
        ("outcome-losing-side-payout", LosingSidePayout),
    ]:
        assert isinstance(make_target(name), cls)
    named = {(v, g) for v, g, _ in DIFFERENTIAL_PAIRS}
    for pair in [
        ("timing-cliff", "timing-cliff-guarded"),
        ("arbitrary-call", "arbitrary-call-guarded"),
        ("outcome-losing-side-payout", "outcome-losing-side-payout-guarded"),
    ]:
        assert pair in named, f"{pair} is registered but not in DIFFERENTIAL_PAIRS"


def test_categories_list_the_mapped_new_pairs():
    cov = {c.category: c for c in coverage_report()}
    assert "timing-cliff" in cov["ordering-timing"].targets
    assert "arbitrary-call" in cov["auth-bypass"].targets
