"""Tests for erc20-transfer-from-zero, staking-unstake-zero and
vault-deposit-self-receiver.

Same non-vacuity discipline as every other pair: the vulnerable target yields an
attacker-reachable invariant violation and the guarded target yields none,
differing in exactly one control.
"""

from __future__ import annotations

from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.coverage import coverage_report
from blackheart.invariants.fromzero_targets import (
    DepositSelfReceiver,
    GuardedDepositSelfReceiver,
    GuardedTransferFromZero,
    GuardedUnstakeZero,
    TransferFromZero,
    UnstakeZero,
)
from blackheart.invariants.registry import DIFFERENTIAL_PAIRS, make_target


def _run(cls, runs=500, steps=10):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


def test_transfer_from_zero_is_exploitable_and_guarded_is_not():
    vuln = _run(TransferFromZero)
    guard = _run(GuardedTransferFromZero)
    assert vuln.failures, "a transferFrom from address(0) that mints must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "no-mint-from-zero" for f in vuln.failures)
    assert guard.failures == [], "a zero-from check must stop the mint"


def test_unstake_zero_is_exploitable_and_guarded_is_not():
    vuln = _run(UnstakeZero)
    guard = _run(GuardedUnstakeZero)
    assert vuln.failures, "a zero-amount unstake that pays out must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "zero-unstake-pays-nothing" for f in vuln.failures)
    assert guard.failures == [], "a zero-amount check must stop the payout"


def test_deposit_self_receiver_is_exploitable_and_guarded_is_not():
    vuln = _run(DepositSelfReceiver)
    guard = _run(GuardedDepositSelfReceiver)
    assert vuln.failures, "a deposit to address(this) that parks shares must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "no-shares-in-vault" for f in vuln.failures)
    assert guard.failures == [], "a self-receiver refusal must hold"


def test_each_pair_differs_only_in_the_control():
    st = TransferFromZero().reset()
    assert TransferFromZero()._rejects_zero_from(st, "address(0)") is False
    assert GuardedTransferFromZero()._rejects_zero_from(st, "address(0)") is True
    st2 = UnstakeZero().reset()
    assert UnstakeZero()._rejects_zero(st2, 0) is False
    assert GuardedUnstakeZero()._rejects_zero(st2, 0) is True
    st3 = DepositSelfReceiver().reset()
    assert DepositSelfReceiver()._rejects_self_receiver(st3, "address(this)") is False
    assert GuardedDepositSelfReceiver()._rejects_self_receiver(st3, "address(this)") is True


def test_pairs_are_registered_and_in_the_differential_catalogue():
    for name, cls in [
        ("erc20-transfer-from-zero", TransferFromZero),
        ("staking-unstake-zero", UnstakeZero),
        ("vault-deposit-self-receiver", DepositSelfReceiver),
    ]:
        assert isinstance(make_target(name), cls)
    named = {(v, g) for v, g, _ in DIFFERENTIAL_PAIRS}
    for pair in [
        ("erc20-transfer-from-zero", "erc20-transfer-from-zero-guarded"),
        ("staking-unstake-zero", "staking-unstake-zero-guarded"),
        ("vault-deposit-self-receiver", "vault-deposit-self-receiver-guarded"),
    ]:
        assert pair in named, f"{pair} is registered but not in DIFFERENTIAL_PAIRS"


def test_categories_list_the_mapped_new_pairs():
    cov = {c.category: c for c in coverage_report()}
    assert "erc20-transfer-from-zero" in cov["silent-transfer-failure"].targets
    assert "staking-unstake-zero" in cov["reward-manipulation"].targets
    assert "vault-deposit-self-receiver" in cov["accounting-manipulation"].targets
