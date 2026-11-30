"""Tests for proxy-unguarded-upgrade, wrapper-stale-rate and native-receive-reentrancy.

Same non-vacuity discipline as every other pair: the vulnerable target yields an
attacker-reachable invariant violation and the guarded target yields none,
differing in exactly one control.
"""

from __future__ import annotations

from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.coverage import coverage_report
from blackheart.invariants.guard_targets import (
    GuardedNativeReceiveReentrancy,
    GuardedStaleRateWrapper,
    GuardedUnguardedUpgrade,
    NativeReceiveReentrancy,
    StaleRateWrapper,
    UnguardedUpgrade,
)
from blackheart.invariants.registry import DIFFERENTIAL_PAIRS, make_target


def _run(cls, runs=500, steps=10):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


def test_proxy_unguarded_upgrade_is_exploitable_and_guarded_is_not():
    vuln = _run(UnguardedUpgrade)
    guard = _run(GuardedUnguardedUpgrade)
    assert vuln.failures, "an unguarded upgrade entry point must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "attacker-cannot-drain-vault" for f in vuln.failures)
    assert guard.failures == [], "an admin-only upgrade must stop the drain"


def test_wrapper_stale_rate_is_exploitable_and_guarded_is_not():
    vuln = _run(StaleRateWrapper)
    guard = _run(GuardedStaleRateWrapper)
    assert vuln.failures, "minting at a stale cached rate must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "shares-backed-at-true-rate" for f in vuln.failures)
    assert guard.failures == [], "minting at the true rate must keep the vault solvent"


def test_native_receive_reentrancy_is_exploitable_and_guarded_is_not():
    vuln = _run(NativeReceiveReentrancy)
    guard = _run(GuardedNativeReceiveReentrancy)
    assert vuln.failures, "a send-before-zero native withdrawal must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "withdrawals-capped-at-balance" for f in vuln.failures)
    assert guard.failures == [], "zeroing before the send must stop the re-entry"


def test_each_pair_differs_only_in_the_control():
    assert UnguardedUpgrade()._may_upgrade(UnguardedUpgrade().reset()) is True
    assert GuardedUnguardedUpgrade()._may_upgrade(GuardedUnguardedUpgrade().reset()) is False
    assert StaleRateWrapper()._shares_for(StaleRateWrapper().reset(), 1000) == 1000
    assert GuardedStaleRateWrapper()._shares_for(GuardedStaleRateWrapper().reset(), 1000) == 500
    assert NativeReceiveReentrancy.ZERO_BEFORE_SEND is False
    assert GuardedNativeReceiveReentrancy.ZERO_BEFORE_SEND is True
    vst = NativeReceiveReentrancy().reset()
    NativeReceiveReentrancy()._withdraw(vst)
    assert vst.total_sent == 200
    gst = GuardedNativeReceiveReentrancy().reset()
    GuardedNativeReceiveReentrancy()._withdraw(gst)
    assert gst.total_sent == 100


def test_pairs_are_registered_and_in_the_differential_catalogue():
    for name, cls in [
        ("proxy-unguarded-upgrade", UnguardedUpgrade),
        ("wrapper-stale-rate", StaleRateWrapper),
        ("native-receive-reentrancy", NativeReceiveReentrancy),
    ]:
        assert isinstance(make_target(name), cls)
    named = {(v, g) for v, g, _ in DIFFERENTIAL_PAIRS}
    for pair in [
        ("proxy-unguarded-upgrade", "proxy-unguarded-upgrade-guarded"),
        ("wrapper-stale-rate", "wrapper-stale-rate-guarded"),
        ("native-receive-reentrancy", "native-receive-reentrancy-guarded"),
    ]:
        assert pair in named, f"{pair} is registered but not in DIFFERENTIAL_PAIRS"


def test_categories_list_the_mapped_new_pairs():
    cov = {c.category: c for c in coverage_report()}
    assert "proxy-unguarded-upgrade" in cov["auth-bypass"].targets
    assert "native-receive-reentrancy" in cov["state-inconsistency"].targets
