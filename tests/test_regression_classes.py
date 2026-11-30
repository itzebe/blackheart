"""Tests for vault-deposit-arbitrary-receiver, lending-liquidate-zero-debt and
oracle-round-regression.

Same non-vacuity discipline as every other pair: the vulnerable target yields an
attacker-reachable invariant violation and the guarded target yields none,
differing in exactly one control.
"""

from __future__ import annotations

from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.coverage import coverage_report
from blackheart.invariants.regression_targets import (
    DepositArbitraryReceiver,
    GuardedDepositArbitraryReceiver,
    GuardedLiquidateZeroDebt,
    GuardedRoundRegression,
    LiquidateZeroDebt,
    RoundRegression,
)
from blackheart.invariants.registry import DIFFERENTIAL_PAIRS, make_target


def _run(cls, runs=500, steps=10):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


def test_deposit_arbitrary_receiver_is_exploitable_and_guarded_is_not():
    vuln = _run(DepositArbitraryReceiver)
    guard = _run(GuardedDepositArbitraryReceiver)
    assert vuln.failures, "a deposit that spends a third party's assets must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "payer-consented" for f in vuln.failures)
    assert guard.failures == [], "an allowance check must stop the third-party spend"


def test_liquidate_zero_debt_is_exploitable_and_guarded_is_not():
    vuln = _run(LiquidateZeroDebt)
    guard = _run(GuardedLiquidateZeroDebt)
    assert vuln.failures, "a zero-debt liquidation that seizes collateral must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "zero-debt-seizes-nothing" for f in vuln.failures)
    assert guard.failures == [], "a zero-debt check must stop the seizure"


def test_round_regression_is_exploitable_and_guarded_is_not():
    vuln = _run(RoundRegression)
    guard = _run(GuardedRoundRegression)
    assert vuln.failures, "a consumer that accepts an older round must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "round-never-regresses" for f in vuln.failures)
    assert guard.failures == [], "a regression check must refuse the old round"


def test_each_pair_differs_only_in_the_control():
    st = DepositArbitraryReceiver().reset()
    assert DepositArbitraryReceiver()._rejects_third_party(st, "victim", "attacker", 0) is False
    assert GuardedDepositArbitraryReceiver()._rejects_third_party(
        st, "victim", "attacker", 0
    ) is True
    st2 = LiquidateZeroDebt().reset()
    assert LiquidateZeroDebt()._rejects_zero(st2, 0) is False
    assert GuardedLiquidateZeroDebt()._rejects_zero(st2, 0) is True
    st3 = RoundRegression().reset()
    assert RoundRegression()._rejects_regression(st3, 50) is False
    assert GuardedRoundRegression()._rejects_regression(st3, 50) is True


def test_pairs_are_registered_and_in_the_differential_catalogue():
    for name, cls in [
        ("vault-deposit-arbitrary-receiver", DepositArbitraryReceiver),
        ("lending-liquidate-zero-debt", LiquidateZeroDebt),
        ("oracle-round-regression", RoundRegression),
    ]:
        assert isinstance(make_target(name), cls)
    named = {(v, g) for v, g, _ in DIFFERENTIAL_PAIRS}
    for pair in [
        ("vault-deposit-arbitrary-receiver", "vault-deposit-arbitrary-receiver-guarded"),
        ("lending-liquidate-zero-debt", "lending-liquidate-zero-debt-guarded"),
        ("oracle-round-regression", "oracle-round-regression-guarded"),
    ]:
        assert pair in named, f"{pair} is registered but not in DIFFERENTIAL_PAIRS"


def test_categories_list_the_mapped_new_pairs():
    cov = {c.category: c for c in coverage_report()}
    assert "vault-deposit-arbitrary-receiver" in cov["accounting-manipulation"].targets
    assert "lending-liquidate-zero-debt" in cov["liquidation-bypass"].targets
    assert "oracle-round-regression" in cov["oracle-manipulation"].targets
