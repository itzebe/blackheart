"""Tests for vault-redeem-zero-assets, lending-repay-zero and oracle-heartbeat-zero.

Same non-vacuity discipline as every other pair: the vulnerable target yields an
attacker-reachable invariant violation and the guarded target yields none,
differing in exactly one control.
"""

from __future__ import annotations

from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.coverage import coverage_report
from blackheart.invariants.heartbeat_targets import (
    GuardedHeartbeatZero,
    GuardedRedeemZero,
    GuardedRepayZero,
    HeartbeatZero,
    RedeemZero,
    RepayZero,
)
from blackheart.invariants.registry import DIFFERENTIAL_PAIRS, make_target


def _run(cls, runs=500, steps=10):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


def test_redeem_zero_is_exploitable_and_guarded_is_not():
    vuln = _run(RedeemZero)
    guard = _run(GuardedRedeemZero)
    assert vuln.failures, "a zero-asset redeem that burns shares must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "zero-redeem-burns-nothing" for f in vuln.failures)
    assert guard.failures == [], "a zero-asset check must stop the burn"


def test_repay_zero_is_exploitable_and_guarded_is_not():
    vuln = _run(RepayZero)
    guard = _run(GuardedRepayZero)
    assert vuln.failures, "a zero-amount repay that clears debt must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "zero-repay-clears-nothing" for f in vuln.failures)
    assert guard.failures == [], "a zero-amount check must stop the clear"


def test_heartbeat_zero_is_exploitable_and_guarded_is_not():
    vuln = _run(HeartbeatZero)
    guard = _run(GuardedHeartbeatZero)
    assert vuln.failures, "a borrow priced on a feed with no heartbeat must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "stale-feed-blocks-borrow" for f in vuln.failures)
    assert guard.failures == [], "a heartbeat check must refuse the borrow"


def test_each_pair_differs_only_in_the_control():
    st = RedeemZero().reset()
    assert RedeemZero()._rejects_zero(st, 0) is False
    assert GuardedRedeemZero()._rejects_zero(st, 0) is True
    st2 = RepayZero().reset()
    assert RepayZero()._rejects_zero(st2, 0) is False
    assert GuardedRepayZero()._rejects_zero(st2, 0) is True
    st3 = HeartbeatZero().reset()
    assert HeartbeatZero()._rejects_stale(st3, 0) is False
    assert GuardedHeartbeatZero()._rejects_stale(st3, 0) is True


def test_pairs_are_registered_and_in_the_differential_catalogue():
    for name, cls in [
        ("vault-redeem-zero-assets", RedeemZero),
        ("lending-repay-zero", RepayZero),
        ("oracle-heartbeat-zero", HeartbeatZero),
    ]:
        assert isinstance(make_target(name), cls)
    named = {(v, g) for v, g, _ in DIFFERENTIAL_PAIRS}
    for pair in [
        ("vault-redeem-zero-assets", "vault-redeem-zero-assets-guarded"),
        ("lending-repay-zero", "lending-repay-zero-guarded"),
        ("oracle-heartbeat-zero", "oracle-heartbeat-zero-guarded"),
    ]:
        assert pair in named, f"{pair} is registered but not in DIFFERENTIAL_PAIRS"


def test_categories_list_the_mapped_new_pairs():
    cov = {c.category: c for c in coverage_report()}
    assert "vault-redeem-zero-assets" in cov["accounting-manipulation"].targets
    assert "lending-repay-zero" in cov["liquidation-bypass"].targets
    assert "oracle-heartbeat-zero" in cov["oracle-manipulation"].targets
