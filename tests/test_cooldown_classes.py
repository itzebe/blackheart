"""Tests for lending-withdraw-zero, staking-stake-zero-cooldown and
oracle-future-timestamp.

Same non-vacuity discipline as every other pair: the vulnerable target yields an
attacker-reachable invariant violation and the guarded target yields none,
differing in exactly one control.
"""

from __future__ import annotations

from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.cooldown_targets import (
    GuardedOracleFutureTimestamp,
    GuardedStakeZeroCooldown,
    GuardedWithdrawZeroPosition,
    OracleFutureTimestamp,
    StakeZeroCooldown,
    WithdrawZeroPosition,
)
from blackheart.invariants.coverage import coverage_report
from blackheart.invariants.registry import DIFFERENTIAL_PAIRS, make_target


def _run(cls, runs=500, steps=10):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


def test_withdraw_zero_position_is_exploitable_and_guarded_is_not():
    vuln = _run(WithdrawZeroPosition)
    guard = _run(GuardedWithdrawZeroPosition)
    assert vuln.failures, "a zero-amount withdraw that closes the position must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "no-close-without-withdraw" for f in vuln.failures)
    assert guard.failures == [], "a zero-amount check must stop the close"


def test_stake_zero_cooldown_is_exploitable_and_guarded_is_not():
    vuln = _run(StakeZeroCooldown)
    guard = _run(GuardedStakeZeroCooldown)
    assert vuln.failures, "a zero-amount stake that starts a cooldown must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "no-cooldown-without-stake" for f in vuln.failures)
    assert guard.failures == [], "a zero-amount check must stop the cooldown"


def test_oracle_future_timestamp_is_exploitable_and_guarded_is_not():
    vuln = _run(OracleFutureTimestamp)
    guard = _run(GuardedOracleFutureTimestamp)
    assert vuln.failures, "an answer dated in the future must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "timestamp-not-future" for f in vuln.failures)
    assert guard.failures == [], "a timestamp check must refuse the answer"


def test_each_pair_differs_only_in_the_control():
    st = WithdrawZeroPosition().reset()
    assert WithdrawZeroPosition()._rejects_zero_amount(st, 0) is False
    assert GuardedWithdrawZeroPosition()._rejects_zero_amount(st, 0) is True
    st2 = StakeZeroCooldown().reset()
    assert StakeZeroCooldown()._rejects_zero(st2, 0) is False
    assert GuardedStakeZeroCooldown()._rejects_zero(st2, 0) is True
    st3 = OracleFutureTimestamp().reset()
    assert OracleFutureTimestamp()._rejects_future(st3, 2000) is False
    assert GuardedOracleFutureTimestamp()._rejects_future(st3, 2000) is True


def test_pairs_are_registered_and_in_the_differential_catalogue():
    for name, cls in [
        ("lending-withdraw-zero", WithdrawZeroPosition),
        ("staking-stake-zero-cooldown", StakeZeroCooldown),
        ("oracle-future-timestamp", OracleFutureTimestamp),
    ]:
        assert isinstance(make_target(name), cls)
    named = {(v, g) for v, g, _ in DIFFERENTIAL_PAIRS}
    for pair in [
        ("lending-withdraw-zero", "lending-withdraw-zero-guarded"),
        ("staking-stake-zero-cooldown", "staking-stake-zero-cooldown-guarded"),
        ("oracle-future-timestamp", "oracle-future-timestamp-guarded"),
    ]:
        assert pair in named, f"{pair} is registered but not in DIFFERENTIAL_PAIRS"


def test_categories_list_the_mapped_new_pairs():
    cov = {c.category: c for c in coverage_report()}
    assert "lending-withdraw-zero" in cov["liquidation-bypass"].targets
    assert "staking-stake-zero-cooldown" in cov["reward-manipulation"].targets
    assert "oracle-future-timestamp" in cov["oracle-manipulation"].targets
