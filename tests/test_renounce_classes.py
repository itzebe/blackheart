"""Tests for erc20-zero-burn, self-liquidation and access-control-renounce.

Same non-vacuity discipline as every other pair: the vulnerable target yields an
attacker-reachable invariant violation and the guarded target yields none,
differing in exactly one control.
"""

from __future__ import annotations

from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.coverage import coverage_report
from blackheart.invariants.registry import DIFFERENTIAL_PAIRS, make_target
from blackheart.invariants.renounce_targets import (
    GuardedRenounceOwnership,
    GuardedSelfLiquidation,
    GuardedZeroBurn,
    RenounceOwnership,
    SelfLiquidation,
    ZeroBurn,
)


def _run(cls, runs=500, steps=10):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


def test_zero_burn_is_exploitable_and_guarded_is_not():
    vuln = _run(ZeroBurn)
    guard = _run(GuardedZeroBurn)
    assert vuln.failures, "a transfer to address(0) must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "supply-not-burned" for f in vuln.failures)
    assert guard.failures == [], "a zero-address check must stop the burn"


def test_self_liquidation_is_exploitable_and_guarded_is_not():
    vuln = _run(SelfLiquidation)
    guard = _run(GuardedSelfLiquidation)
    assert vuln.failures, "a self-liquidation of a healthy position must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "no-bonus-on-healthy" for f in vuln.failures)
    assert guard.failures == [], "a health check must refuse the self-liquidation"


def test_renounce_is_exploitable_and_guarded_is_not():
    vuln = _run(RenounceOwnership)
    guard = _run(GuardedRenounceOwnership)
    assert vuln.failures, "an unguarded renounceOwnership must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "owner-never-zero" for f in vuln.failures)
    assert guard.failures == [], "an owner-only renounce must not orphan the contract"


def test_each_pair_differs_only_in_the_control():
    st = ZeroBurn().reset()
    assert ZeroBurn()._checks_zero_address(st, "address(0)") is False
    assert GuardedZeroBurn()._checks_zero_address(st, "address(0)") is True
    st2 = SelfLiquidation().reset()
    assert SelfLiquidation()._liquidatable(st2) is True
    assert GuardedSelfLiquidation()._liquidatable(st2) is False
    st3 = RenounceOwnership().reset()
    assert RenounceOwnership()._may_renounce(st3, "attacker") is True
    assert GuardedRenounceOwnership()._may_renounce(st3, "attacker") is False


def test_pairs_are_registered_and_in_the_differential_catalogue():
    for name, cls in [
        ("erc20-zero-burn", ZeroBurn),
        ("self-liquidation", SelfLiquidation),
        ("access-control-renounce", RenounceOwnership),
    ]:
        assert isinstance(make_target(name), cls)
    named = {(v, g) for v, g, _ in DIFFERENTIAL_PAIRS}
    for pair in [
        ("erc20-zero-burn", "erc20-zero-burn-guarded"),
        ("self-liquidation", "self-liquidation-guarded"),
        ("access-control-renounce", "access-control-renounce-guarded"),
    ]:
        assert pair in named, f"{pair} is registered but not in DIFFERENTIAL_PAIRS"


def test_categories_list_the_mapped_new_pairs():
    cov = {c.category: c for c in coverage_report()}
    assert "erc20-zero-burn" in cov["silent-transfer-failure"].targets
    assert "self-liquidation" in cov["liquidation-bypass"].targets
    assert "access-control-renounce" in cov["access-control"].targets
