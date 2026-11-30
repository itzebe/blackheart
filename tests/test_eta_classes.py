"""Tests for lending-repay-onbehalfof, vault-withdraw-zero-shares and
governance-eta-zero.

Same non-vacuity discipline as every other pair: the vulnerable target yields an
attacker-reachable invariant violation and the guarded target yields none,
differing in exactly one control.
"""

from __future__ import annotations

from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.coverage import coverage_report
from blackheart.invariants.eta_targets import (
    EtaZero,
    GuardedEtaZero,
    GuardedRepayOnBehalfOf,
    GuardedZeroSharesWithdraw,
    RepayOnBehalfOf,
    ZeroSharesWithdraw,
)
from blackheart.invariants.registry import DIFFERENTIAL_PAIRS, make_target


def _run(cls, runs=500, steps=10):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


def test_repay_onbehalfof_is_exploitable_and_guarded_is_not():
    vuln = _run(RepayOnBehalfOf)
    guard = _run(GuardedRepayOnBehalfOf)
    assert vuln.failures, "a repay that debits the onBehalfOf account must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "payer-is-debited" for f in vuln.failures)
    assert guard.failures == [], "debiting the payer must hold"


def test_zero_shares_withdraw_is_exploitable_and_guarded_is_not():
    vuln = _run(ZeroSharesWithdraw)
    guard = _run(GuardedZeroSharesWithdraw)
    assert vuln.failures, "a zero-share withdrawal that pays out must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "zero-shares-pays-nothing" for f in vuln.failures)
    assert guard.failures == [], "a zero-share check must stop the payout"


def test_eta_zero_is_exploitable_and_guarded_is_not():
    vuln = _run(EtaZero)
    guard = _run(GuardedEtaZero)
    assert vuln.failures, "a proposal with an unset ETA must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "eta-required" for f in vuln.failures)
    assert guard.failures == [], "an ETA check must refuse execution"


def test_each_pair_differs_only_in_the_control():
    st = RepayOnBehalfOf().reset()
    assert RepayOnBehalfOf()._debits_payer(st) is False
    assert GuardedRepayOnBehalfOf()._debits_payer(st) is True
    st2 = ZeroSharesWithdraw().reset()
    assert ZeroSharesWithdraw()._rejects_zero_shares(st2, 0) is False
    assert GuardedZeroSharesWithdraw()._rejects_zero_shares(st2, 0) is True
    st3 = EtaZero().reset()
    assert EtaZero()._may_execute(st3) is True
    assert GuardedEtaZero()._may_execute(st3) is False


def test_pairs_are_registered_and_in_the_differential_catalogue():
    for name, cls in [
        ("lending-repay-onbehalfof", RepayOnBehalfOf),
        ("vault-withdraw-zero-shares", ZeroSharesWithdraw),
        ("governance-eta-zero", EtaZero),
    ]:
        assert isinstance(make_target(name), cls)
    named = {(v, g) for v, g, _ in DIFFERENTIAL_PAIRS}
    for pair in [
        ("lending-repay-onbehalfof", "lending-repay-onbehalfof-guarded"),
        ("vault-withdraw-zero-shares", "vault-withdraw-zero-shares-guarded"),
        ("governance-eta-zero", "governance-eta-zero-guarded"),
    ]:
        assert pair in named, f"{pair} is registered but not in DIFFERENTIAL_PAIRS"


def test_categories_list_the_mapped_new_pairs():
    cov = {c.category: c for c in coverage_report()}
    assert "lending-repay-onbehalfof" in cov["liquidation-bypass"].targets
    assert "vault-withdraw-zero-shares" in cov["accounting-manipulation"].targets
    assert "governance-eta-zero" in cov["governance-manipulation"].targets
