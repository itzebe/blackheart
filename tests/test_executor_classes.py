"""Tests for lending-repay-zero-onbehalf, governance-executor-zero and
oracle-decimals-zero.

Same non-vacuity discipline as every other pair: the vulnerable target yields an
attacker-reachable invariant violation and the guarded target yields none,
differing in exactly one control.
"""

from __future__ import annotations

from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.coverage import coverage_report
from blackheart.invariants.executor_targets import (
    DecimalsZero,
    ExecutorZero,
    GuardedDecimalsZero,
    GuardedExecutorZero,
    GuardedRepayZeroOnBehalf,
    RepayZeroOnBehalf,
)
from blackheart.invariants.registry import DIFFERENTIAL_PAIRS, make_target


def _run(cls, runs=500, steps=10):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


def test_repay_zero_onbehalf_is_exploitable_and_guarded_is_not():
    vuln = _run(RepayZeroOnBehalf)
    guard = _run(GuardedRepayZeroOnBehalf)
    assert vuln.failures, "a repay to address(0) that burns the credit must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "credit-not-burned" for f in vuln.failures)
    assert guard.failures == [], "a zero-onBehalfOf check must stop the burn"


def test_executor_zero_is_exploitable_and_guarded_is_not():
    vuln = _run(ExecutorZero)
    guard = _run(GuardedExecutorZero)
    assert vuln.failures, "a proposal with an unset executor must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "executor-required" for f in vuln.failures)
    assert guard.failures == [], "an executor check must refuse execution"


def test_decimals_zero_is_exploitable_and_guarded_is_not():
    vuln = _run(DecimalsZero)
    guard = _run(GuardedDecimalsZero)
    assert vuln.failures, "a feed with no decimals must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "decimals-required" for f in vuln.failures)
    assert guard.failures == [], "a decimals check must refuse the borrow"


def test_each_pair_differs_only_in_the_control():
    st = RepayZeroOnBehalf().reset()
    assert RepayZeroOnBehalf()._rejects_zero_onbehalf(st, "address(0)") is False
    assert GuardedRepayZeroOnBehalf()._rejects_zero_onbehalf(st, "address(0)") is True
    st2 = ExecutorZero().reset()
    assert ExecutorZero()._rejects_no_executor(st2) is False
    assert GuardedExecutorZero()._rejects_no_executor(st2) is True
    st3 = DecimalsZero().reset()
    assert DecimalsZero()._rejects_zero_decimals(st3) is False
    assert GuardedDecimalsZero()._rejects_zero_decimals(st3) is True


def test_pairs_are_registered_and_in_the_differential_catalogue():
    for name, cls in [
        ("lending-repay-zero-onbehalf", RepayZeroOnBehalf),
        ("governance-executor-zero", ExecutorZero),
        ("oracle-decimals-zero", DecimalsZero),
    ]:
        assert isinstance(make_target(name), cls)
    named = {(v, g) for v, g, _ in DIFFERENTIAL_PAIRS}
    for pair in [
        ("lending-repay-zero-onbehalf", "lending-repay-zero-onbehalf-guarded"),
        ("governance-executor-zero", "governance-executor-zero-guarded"),
        ("oracle-decimals-zero", "oracle-decimals-zero-guarded"),
    ]:
        assert pair in named, f"{pair} is registered but not in DIFFERENTIAL_PAIRS"


def test_categories_list_the_mapped_new_pairs():
    cov = {c.category: c for c in coverage_report()}
    assert "lending-repay-zero-onbehalf" in cov["liquidation-bypass"].targets
    assert "governance-executor-zero" in cov["governance-manipulation"].targets
    assert "oracle-decimals-zero" in cov["oracle-manipulation"].targets
