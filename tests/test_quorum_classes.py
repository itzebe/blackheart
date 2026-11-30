"""Tests for vault-withdraw-zero-receiver, governance-quorum-zero and
erc20-approve-self-contract.

Same non-vacuity discipline as every other pair: the vulnerable target yields an
attacker-reachable invariant violation and the guarded target yields none,
differing in exactly one control.
"""

from __future__ import annotations

from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.coverage import coverage_report
from blackheart.invariants.quorum_targets import (
    ApproveSelfContract,
    GuardedApproveSelfContract,
    GuardedQuorumZero,
    GuardedWithdrawZeroReceiver,
    QuorumZero,
    WithdrawZeroReceiver,
)
from blackheart.invariants.registry import DIFFERENTIAL_PAIRS, make_target


def _run(cls, runs=500, steps=10):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


def test_withdraw_zero_receiver_is_exploitable_and_guarded_is_not():
    vuln = _run(WithdrawZeroReceiver)
    guard = _run(GuardedWithdrawZeroReceiver)
    assert vuln.failures, "a withdraw to address(0) that burns shares must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "no-burn-on-withdraw" for f in vuln.failures)
    assert guard.failures == [], "a zero-receiver check must stop the burn"


def test_quorum_zero_is_exploitable_and_guarded_is_not():
    vuln = _run(QuorumZero)
    guard = _run(GuardedQuorumZero)
    assert vuln.failures, "a proposal with a zero quorum must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "quorum-required" for f in vuln.failures)
    assert guard.failures == [], "a quorum check must refuse the proposal"


def test_approve_self_contract_is_exploitable_and_guarded_is_not():
    vuln = _run(ApproveSelfContract)
    guard = _run(GuardedApproveSelfContract)
    assert vuln.failures, "an approve to address(this) must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "no-self-allowance" for f in vuln.failures)
    assert guard.failures == [], "a self-contract refusal must hold"


def test_each_pair_differs_only_in_the_control():
    st = WithdrawZeroReceiver().reset()
    assert WithdrawZeroReceiver()._rejects_zero_receiver(st, "address(0)") is False
    assert GuardedWithdrawZeroReceiver()._rejects_zero_receiver(st, "address(0)") is True
    st2 = QuorumZero().reset()
    assert QuorumZero()._rejects_no_quorum(st2) is False
    assert GuardedQuorumZero()._rejects_no_quorum(st2) is True
    st3 = ApproveSelfContract().reset()
    assert ApproveSelfContract()._rejects_self_contract(st3, "address(this)") is False
    assert GuardedApproveSelfContract()._rejects_self_contract(st3, "address(this)") is True


def test_pairs_are_registered_and_in_the_differential_catalogue():
    for name, cls in [
        ("vault-withdraw-zero-receiver", WithdrawZeroReceiver),
        ("governance-quorum-zero", QuorumZero),
        ("erc20-approve-self-contract", ApproveSelfContract),
    ]:
        assert isinstance(make_target(name), cls)
    named = {(v, g) for v, g, _ in DIFFERENTIAL_PAIRS}
    for pair in [
        ("vault-withdraw-zero-receiver", "vault-withdraw-zero-receiver-guarded"),
        ("governance-quorum-zero", "governance-quorum-zero-guarded"),
        ("erc20-approve-self-contract", "erc20-approve-self-contract-guarded"),
    ]:
        assert pair in named, f"{pair} is registered but not in DIFFERENTIAL_PAIRS"


def test_categories_list_the_mapped_new_pairs():
    cov = {c.category: c for c in coverage_report()}
    assert "vault-withdraw-zero-receiver" in cov["accounting-manipulation"].targets
    assert "governance-quorum-zero" in cov["governance-manipulation"].targets
    assert "erc20-approve-self-contract" in cov["silent-transfer-failure"].targets
