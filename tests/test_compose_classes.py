"""Tests for delegatecall-storage-overwrite, oracle-zero-price and
cross-protocol-unguarded-rate.

Same non-vacuity discipline as every other pair: the vulnerable target yields an
attacker-reachable invariant violation and the guarded target yields none,
differing in exactly one control.
"""

from __future__ import annotations

from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.compose_targets import (
    DelegateStorageOverwrite,
    GuardedDelegateStorageOverwrite,
    GuardedUnguardedRate,
    GuardedZeroPriceRepay,
    UnguardedRate,
    ZeroPriceRepay,
)
from blackheart.invariants.coverage import coverage_report
from blackheart.invariants.registry import DIFFERENTIAL_PAIRS, make_target


def _run(cls, runs=500, steps=10):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


def test_delegatecall_storage_overwrite_is_exploitable_and_guarded_is_not():
    vuln = _run(DelegateStorageOverwrite)
    guard = _run(GuardedDelegateStorageOverwrite)
    assert vuln.failures, "a delegatecall to a caller-supplied target must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "owner-unchanged" for f in vuln.failures)
    assert guard.failures == [], "an allowlisted target must block the overwrite"


def test_zero_price_repay_is_exploitable_and_guarded_is_not():
    vuln = _run(ZeroPriceRepay)
    guard = _run(GuardedZeroPriceRepay)
    assert vuln.failures, "a debt cleared at a zero price must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "debt-repaid-at-value" for f in vuln.failures)
    assert guard.failures == [], "a non-positive price must be refused"


def test_unguarded_rate_is_exploitable_and_guarded_is_not():
    vuln = _run(UnguardedRate)
    guard = _run(GuardedUnguardedRate)
    assert vuln.failures, "an attacker-set rate must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "borrow-within-collateral" for f in vuln.failures)
    assert guard.failures == [], "an owner-only rate setter must stop the inflation"


def test_each_pair_differs_only_in_the_control():
    st = DelegateStorageOverwrite().reset()
    assert DelegateStorageOverwrite()._may_delegate(st, 1) is True
    assert GuardedDelegateStorageOverwrite()._may_delegate(st, 1) is False
    st2 = ZeroPriceRepay().reset()
    assert ZeroPriceRepay()._price_ok(st2) is True
    assert GuardedZeroPriceRepay()._price_ok(st2) is False
    st3 = UnguardedRate().reset()
    assert UnguardedRate()._may_set_rate(st3, "attacker") is True
    assert GuardedUnguardedRate()._may_set_rate(st3, "attacker") is False


def test_pairs_are_registered_and_in_the_differential_catalogue():
    for name, cls in [
        ("delegatecall-storage-overwrite", DelegateStorageOverwrite),
        ("oracle-zero-price", ZeroPriceRepay),
        ("cross-protocol-unguarded-rate", UnguardedRate),
    ]:
        assert isinstance(make_target(name), cls)
    named = {(v, g) for v, g, _ in DIFFERENTIAL_PAIRS}
    for pair in [
        ("delegatecall-storage-overwrite", "delegatecall-storage-overwrite-guarded"),
        ("oracle-zero-price", "oracle-zero-price-guarded"),
        ("cross-protocol-unguarded-rate", "cross-protocol-unguarded-rate-guarded"),
    ]:
        assert pair in named, f"{pair} is registered but not in DIFFERENTIAL_PAIRS"


def test_categories_list_the_mapped_new_pairs():
    cov = {c.category: c for c in coverage_report()}
    assert "delegatecall-storage-overwrite" in cov["auth-bypass"].targets
    assert "cross-protocol-unguarded-rate" in cov["cross-protocol-trust"].targets
    assert "oracle-zero-price" in cov["oracle-manipulation"].targets
