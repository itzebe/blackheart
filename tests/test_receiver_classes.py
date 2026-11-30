"""Tests for vault-deposit-zero-receiver, erc20-self-transfer and lending-borrow-zero.

Same non-vacuity discipline as every other pair: the vulnerable target yields an
attacker-reachable invariant violation and the guarded target yields none,
differing in exactly one control.
"""

from __future__ import annotations

from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.coverage import coverage_report
from blackheart.invariants.receiver_targets import (
    BorrowZero,
    DepositZeroReceiver,
    GuardedBorrowZero,
    GuardedDepositZeroReceiver,
    GuardedSelfTransfer,
    SelfTransfer,
)
from blackheart.invariants.registry import DIFFERENTIAL_PAIRS, make_target


def _run(cls, runs=500, steps=10):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


def test_deposit_zero_receiver_is_exploitable_and_guarded_is_not():
    vuln = _run(DepositZeroReceiver)
    guard = _run(GuardedDepositZeroReceiver)
    assert vuln.failures, "a deposit to address(0) that burns shares must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "no-burn-on-deposit" for f in vuln.failures)
    assert guard.failures == [], "a zero-receiver check must stop the burn"


def test_self_transfer_is_exploitable_and_guarded_is_not():
    vuln = _run(SelfTransfer)
    guard = _run(GuardedSelfTransfer)
    assert vuln.failures, "a self-transfer that mints must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "supply-unchanged" for f in vuln.failures)
    assert guard.failures == [], "a from == to no-op must hold"


def test_borrow_zero_is_exploitable_and_guarded_is_not():
    vuln = _run(BorrowZero)
    guard = _run(GuardedBorrowZero)
    assert vuln.failures, "a zero borrow that pays out must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "zero-borrow-pays-nothing" for f in vuln.failures)
    assert guard.failures == [], "a zero-borrow check must stop the payout"


def test_each_pair_differs_only_in_the_control():
    st = DepositZeroReceiver().reset()
    assert DepositZeroReceiver()._rejects_receiver(st, "address(0)") is False
    assert GuardedDepositZeroReceiver()._rejects_receiver(st, "address(0)") is True
    st2 = SelfTransfer().reset()
    assert SelfTransfer()._skips_self_transfer(st2, "attacker", "attacker") is False
    assert GuardedSelfTransfer()._skips_self_transfer(st2, "attacker", "attacker") is True
    st3 = BorrowZero().reset()
    assert BorrowZero()._rejects_zero(st3, 0) is False
    assert GuardedBorrowZero()._rejects_zero(st3, 0) is True


def test_pairs_are_registered_and_in_the_differential_catalogue():
    for name, cls in [
        ("vault-deposit-zero-receiver", DepositZeroReceiver),
        ("erc20-self-transfer", SelfTransfer),
        ("lending-borrow-zero", BorrowZero),
    ]:
        assert isinstance(make_target(name), cls)
    named = {(v, g) for v, g, _ in DIFFERENTIAL_PAIRS}
    for pair in [
        ("vault-deposit-zero-receiver", "vault-deposit-zero-receiver-guarded"),
        ("erc20-self-transfer", "erc20-self-transfer-guarded"),
        ("lending-borrow-zero", "lending-borrow-zero-guarded"),
    ]:
        assert pair in named, f"{pair} is registered but not in DIFFERENTIAL_PAIRS"


def test_categories_list_the_mapped_new_pairs():
    cov = {c.category: c for c in coverage_report()}
    assert "vault-deposit-zero-receiver" in cov["accounting-manipulation"].targets
    assert "erc20-self-transfer" in cov["silent-transfer-failure"].targets
    assert "lending-borrow-zero" in cov["liquidation-bypass"].targets
