"""Tests for three more universal attack classes and their guarded controls.

Each pair must obey the same non-vacuity discipline as every other model: the
vulnerable target yields an attacker-reachable invariant violation and the
guarded target yields none, differing in exactly one control.
"""

from __future__ import annotations

from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.coverage import coverage_report
from blackheart.invariants.deep_targets import (
    AllowanceReuseToken,
    GuardedAllowanceReuseToken,
    GuardedOracleStalenessMarket,
    GuardedReadOnlyReentrancyVault,
    OracleStalenessMarket,
    ReadOnlyReentrancyVault,
)
from blackheart.invariants.registry import DIFFERENTIAL_PAIRS, make_target


def _run(cls, runs=500, steps=10):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


def test_oracle_staleness_is_exploitable_and_guarded_is_not():
    vuln = _run(OracleStalenessMarket)
    guard = _run(GuardedOracleStalenessMarket)
    assert vuln.failures, "lending against a stale feed must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    ids = {f.inv_id for f in vuln.failures}
    assert "no-loan-against-stale-price" in ids
    assert "no-unbacked-debt" in ids
    assert guard.failures == [], "a freshness check must refuse a stale borrow"


def test_allowance_reuse_is_exploitable_and_guarded_is_not():
    vuln = _run(AllowanceReuseToken)
    guard = _run(GuardedAllowanceReuseToken)
    assert vuln.failures, "spending one approval twice must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "single-approval-not-exceeded" for f in vuln.failures)
    assert guard.failures == [], "a remaining-allowance check must stop the second spend"


def test_readonly_reentrancy_is_exploitable_and_guarded_is_not():
    vuln = _run(ReadOnlyReentrancyVault)
    guard = _run(GuardedReadOnlyReentrancyVault)
    assert vuln.failures, "lending against a mid-callback price must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "no-lend-on-inconsistent-price" for f in vuln.failures)
    assert guard.failures == [], "a settled-price view must not over-value collateral"


def test_each_pair_differs_only_in_the_control():
    # Oracle staleness: the freshness gate is the only difference.
    assert OracleStalenessMarket()._may_borrow(OracleStalenessMarket().reset()) is True
    stale = GuardedOracleStalenessMarket().reset()
    stale.clock = 5
    assert GuardedOracleStalenessMarket()._may_borrow(stale) is False
    # Allowance reuse: the remaining-allowance check is the only difference.
    assert AllowanceReuseToken()._may_spend(AllowanceReuseToken().reset(), 100) is True
    spent = GuardedAllowanceReuseToken().reset()
    spent.spent = 100
    assert GuardedAllowanceReuseToken()._may_spend(spent, 100) is False
    # Read-only reentrancy: the mid-callback price guard is the only difference.
    mid = ReadOnlyReentrancyVault().reset()
    mid.total_shares = 500
    mid.mid_callback = True
    assert ReadOnlyReentrancyVault()._price(mid) != GuardedReadOnlyReentrancyVault()._price(mid)


def test_pairs_are_registered_and_in_the_differential_catalogue():
    for name, cls in [
        ("oracle-staleness", OracleStalenessMarket),
        ("allowance-reuse", AllowanceReuseToken),
        ("readonly-reentrancy", ReadOnlyReentrancyVault),
    ]:
        assert isinstance(make_target(name), cls)
    named = {(v, g) for v, g, _ in DIFFERENTIAL_PAIRS}
    for pair in [
        ("oracle-staleness", "oracle-staleness-guarded"),
        ("allowance-reuse", "allowance-reuse-guarded"),
        ("readonly-reentrancy", "readonly-reentrancy-guarded"),
    ]:
        assert pair in named, f"{pair} is registered but not in DIFFERENTIAL_PAIRS"


def test_categories_list_the_new_pairs():
    cov = {c.category: c for c in coverage_report()}
    assert "oracle-staleness" in cov["oracle-manipulation"].targets
    assert "allowance-reuse" in cov["replay-forgery"].targets
    assert "readonly-reentrancy" in cov["callback-reentrancy"].targets
