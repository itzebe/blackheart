"""Tests for lending-borrow-zero-onbehalf, staking-stake-zero-rewards and
vault-redeem-zero-receiver.

Same non-vacuity discipline as every other pair: the vulnerable target yields an
attacker-reachable invariant violation and the guarded target yields none,
differing in exactly one control.
"""

from __future__ import annotations

from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.coverage import coverage_report
from blackheart.invariants.redeem_targets import (
    BorrowZeroOnBehalf,
    GuardedBorrowZeroOnBehalf,
    GuardedRedeemZeroReceiver,
    GuardedStakeZeroRewards,
    RedeemZeroReceiver,
    StakeZeroRewards,
)
from blackheart.invariants.registry import DIFFERENTIAL_PAIRS, make_target


def _run(cls, runs=500, steps=10):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


def test_borrow_zero_onbehalf_is_exploitable_and_guarded_is_not():
    vuln = _run(BorrowZeroOnBehalf)
    guard = _run(GuardedBorrowZeroOnBehalf)
    assert vuln.failures, "a borrow to address(0) that mints debt to nobody must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "credit-not-burned" for f in vuln.failures)
    assert guard.failures == [], "a zero-onBehalfOf check must stop the mint"


def test_stake_zero_rewards_is_exploitable_and_guarded_is_not():
    vuln = _run(StakeZeroRewards)
    guard = _run(GuardedStakeZeroRewards)
    assert vuln.failures, "a zero-amount stake that accrues rewards must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "no-rewards-without-stake" for f in vuln.failures)
    assert guard.failures == [], "a zero-amount check must stop the accrual"


def test_redeem_zero_receiver_is_exploitable_and_guarded_is_not():
    vuln = _run(RedeemZeroReceiver)
    guard = _run(GuardedRedeemZeroReceiver)
    assert vuln.failures, "a redeem to address(0) that burns shares must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "no-burn-on-redeem" for f in vuln.failures)
    assert guard.failures == [], "a zero-receiver check must stop the burn"


def test_each_pair_differs_only_in_the_control():
    st = BorrowZeroOnBehalf().reset()
    assert BorrowZeroOnBehalf()._rejects_zero_onbehalf(st, "address(0)") is False
    assert GuardedBorrowZeroOnBehalf()._rejects_zero_onbehalf(st, "address(0)") is True
    st2 = StakeZeroRewards().reset()
    assert StakeZeroRewards()._rejects_zero(st2, 0) is False
    assert GuardedStakeZeroRewards()._rejects_zero(st2, 0) is True
    st3 = RedeemZeroReceiver().reset()
    assert RedeemZeroReceiver()._rejects_zero_receiver(st3, "address(0)") is False
    assert GuardedRedeemZeroReceiver()._rejects_zero_receiver(st3, "address(0)") is True


def test_pairs_are_registered_and_in_the_differential_catalogue():
    for name, cls in [
        ("lending-borrow-zero-onbehalf", BorrowZeroOnBehalf),
        ("staking-stake-zero-rewards", StakeZeroRewards),
        ("vault-redeem-zero-receiver", RedeemZeroReceiver),
    ]:
        assert isinstance(make_target(name), cls)
    named = {(v, g) for v, g, _ in DIFFERENTIAL_PAIRS}
    for pair in [
        ("lending-borrow-zero-onbehalf", "lending-borrow-zero-onbehalf-guarded"),
        ("staking-stake-zero-rewards", "staking-stake-zero-rewards-guarded"),
        ("vault-redeem-zero-receiver", "vault-redeem-zero-receiver-guarded"),
    ]:
        assert pair in named, f"{pair} is registered but not in DIFFERENTIAL_PAIRS"


def test_categories_list_the_mapped_new_pairs():
    cov = {c.category: c for c in coverage_report()}
    assert "lending-borrow-zero-onbehalf" in cov["liquidation-bypass"].targets
    assert "staking-stake-zero-rewards" in cov["reward-manipulation"].targets
    assert "vault-redeem-zero-receiver" in cov["accounting-manipulation"].targets
