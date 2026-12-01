"""Tests for lending-supply-zero, governance-execute-stale-eta and
staking-withdraw-zero-receiver.

Same non-vacuity discipline as every other pair: the vulnerable target yields an
attacker-reachable invariant violation and the guarded target yields none,
differing in exactly one control.
"""

from __future__ import annotations

from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.coverage import coverage_report
from blackheart.invariants.registry import DIFFERENTIAL_PAIRS, make_target
from blackheart.invariants.supply_targets import (
    ExecuteStaleEta,
    GuardedExecuteStaleEta,
    GuardedStakingWithdrawZeroReceiver,
    GuardedSupplyZero,
    StakingWithdrawZeroReceiver,
    SupplyZero,
)


def _run(cls, runs=500, steps=10):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


def test_supply_zero_is_exploitable_and_guarded_is_not():
    vuln = _run(SupplyZero)
    guard = _run(GuardedSupplyZero)
    assert vuln.failures, "a zero-asset supply that mints shares must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "no-shares-without-assets" for f in vuln.failures)
    assert guard.failures == [], "a zero-asset check must stop the mint"


def test_execute_stale_eta_is_exploitable_and_guarded_is_not():
    vuln = _run(ExecuteStaleEta)
    guard = _run(GuardedExecuteStaleEta)
    assert vuln.failures, "an execute with a stale ETA must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "no-stale-execution" for f in vuln.failures)
    assert guard.failures == [], "a staleness check must refuse execution"


def test_staking_withdraw_zero_receiver_is_exploitable_and_guarded_is_not():
    vuln = _run(StakingWithdrawZeroReceiver)
    guard = _run(GuardedStakingWithdrawZeroReceiver)
    assert vuln.failures, "a staking withdraw to address(0) that burns the stake must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "no-burn-on-withdraw" for f in vuln.failures)
    assert guard.failures == [], "a zero-receiver check must stop the burn"


def test_each_pair_differs_only_in_the_control():
    st = SupplyZero().reset()
    assert SupplyZero()._rejects_zero_assets(st, 0) is False
    assert GuardedSupplyZero()._rejects_zero_assets(st, 0) is True
    st2 = ExecuteStaleEta().reset()
    assert ExecuteStaleEta()._rejects_stale(st2) is False
    assert GuardedExecuteStaleEta()._rejects_stale(st2) is True
    st3 = StakingWithdrawZeroReceiver().reset()
    assert StakingWithdrawZeroReceiver()._rejects_zero_receiver(st3, "address(0)") is False
    assert GuardedStakingWithdrawZeroReceiver()._rejects_zero_receiver(st3, "address(0)") is True


def test_pairs_are_registered_and_in_the_differential_catalogue():
    for name, cls in [
        ("lending-supply-zero", SupplyZero),
        ("governance-execute-stale-eta", ExecuteStaleEta),
        ("staking-withdraw-zero-receiver", StakingWithdrawZeroReceiver),
    ]:
        assert isinstance(make_target(name), cls)
    named = {(v, g) for v, g, _ in DIFFERENTIAL_PAIRS}
    for pair in [
        ("lending-supply-zero", "lending-supply-zero-guarded"),
        ("governance-execute-stale-eta", "governance-execute-stale-eta-guarded"),
        ("staking-withdraw-zero-receiver", "staking-withdraw-zero-receiver-guarded"),
    ]:
        assert pair in named, f"{pair} is registered but not in DIFFERENTIAL_PAIRS"


def test_categories_list_the_mapped_new_pairs():
    cov = {c.category: c for c in coverage_report()}
    assert "lending-supply-zero" in cov["liquidation-bypass"].targets
    assert "governance-execute-stale-eta" in cov["governance-manipulation"].targets
    assert "staking-withdraw-zero-receiver" in cov["reward-manipulation"].targets
