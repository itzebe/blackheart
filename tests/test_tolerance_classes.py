"""Tests for proxy-selfdestruct, erc4626-max-deposit-bypass and timing-tolerance.

Same non-vacuity discipline as every other pair: the vulnerable target yields an
attacker-reachable invariant violation and the guarded target yields none,
differing in exactly one control.
"""

from __future__ import annotations

from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.coverage import coverage_report
from blackheart.invariants.registry import DIFFERENTIAL_PAIRS, make_target
from blackheart.invariants.tolerance_targets import (
    GuardedMaxDepositBypass,
    GuardedProxySelfdestruct,
    GuardedTimestampTolerance,
    MaxDepositBypass,
    ProxySelfdestruct,
    TimestampTolerance,
)


def _run(cls, runs=500, steps=10):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


def test_proxy_selfdestruct_is_exploitable_and_guarded_is_not():
    vuln = _run(ProxySelfdestruct)
    guard = _run(GuardedProxySelfdestruct)
    assert vuln.failures, "a selfdestruct in the implementation must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "proxy-code-intact" for f in vuln.failures)
    assert guard.failures == [], "an implementation that cannot selfdestruct keeps the proxy intact"


def test_max_deposit_bypass_is_exploitable_and_guarded_is_not():
    vuln = _run(MaxDepositBypass)
    guard = _run(GuardedMaxDepositBypass)
    assert vuln.failures, "a deposit above the cap must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "deposit-within-cap" for f in vuln.failures)
    assert guard.failures == [], "a cap check must refuse the over-deposit"


def test_timestamp_tolerance_is_exploitable_and_guarded_is_not():
    vuln = _run(TimestampTolerance)
    guard = _run(GuardedTimestampTolerance)
    assert vuln.failures, "a tolerance around the close must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "no-entry-after-close" for f in vuln.failures)
    assert guard.failures == [], "a strict close must refuse the late entry"


def test_each_pair_differs_only_in_the_control():
    st = ProxySelfdestruct().reset()
    assert ProxySelfdestruct()._impl_may_selfdestruct(st) is True
    assert GuardedProxySelfdestruct()._impl_may_selfdestruct(st) is False
    st2 = MaxDepositBypass().reset()
    assert MaxDepositBypass()._within_cap(st2, 2000) is True
    assert GuardedMaxDepositBypass()._within_cap(st2, 2000) is False
    st3 = TimestampTolerance().reset()
    assert TimestampTolerance()._may_enter(st3) is True
    assert GuardedTimestampTolerance()._may_enter(st3) is False


def test_pairs_are_registered_and_in_the_differential_catalogue():
    for name, cls in [
        ("proxy-selfdestruct", ProxySelfdestruct),
        ("erc4626-max-deposit-bypass", MaxDepositBypass),
        ("timing-tolerance", TimestampTolerance),
    ]:
        assert isinstance(make_target(name), cls)
    named = {(v, g) for v, g, _ in DIFFERENTIAL_PAIRS}
    for pair in [
        ("proxy-selfdestruct", "proxy-selfdestruct-guarded"),
        ("erc4626-max-deposit-bypass", "erc4626-max-deposit-bypass-guarded"),
        ("timing-tolerance", "timing-tolerance-guarded"),
    ]:
        assert pair in named, f"{pair} is registered but not in DIFFERENTIAL_PAIRS"


def test_categories_list_the_mapped_new_pairs():
    cov = {c.category: c for c in coverage_report()}
    assert "proxy-selfdestruct" in cov["auth-bypass"].targets
    assert "erc4626-max-deposit-bypass" in cov["accounting-manipulation"].targets
    assert "timing-tolerance" in cov["ordering-timing"].targets
