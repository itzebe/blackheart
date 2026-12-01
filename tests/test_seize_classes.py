"""Tests for lending-liquidate-zero-seize, oracle-answer-negative and
vault-withdraw-zero-owner.

Same non-vacuity discipline as every other pair: the vulnerable target yields an
attacker-reachable invariant violation and the guarded target yields none,
differing in exactly one control.
"""

from __future__ import annotations

from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.coverage import coverage_report
from blackheart.invariants.registry import DIFFERENTIAL_PAIRS, make_target
from blackheart.invariants.seize_targets import (
    GuardedLiquidateZeroSeize,
    GuardedOracleAnswerNegative,
    GuardedWithdrawZeroOwner,
    LiquidateZeroSeize,
    OracleAnswerNegative,
    WithdrawZeroOwner,
)


def _run(cls, runs=500, steps=10):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


def test_liquidate_zero_seize_is_exploitable_and_guarded_is_not():
    vuln = _run(LiquidateZeroSeize)
    guard = _run(GuardedLiquidateZeroSeize)
    assert vuln.failures, "a liquidation that drops debt while seizing nothing must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "no-debt-drop-without-seize" for f in vuln.failures)
    assert guard.failures == [], "a seize check must refuse the liquidation"


def test_oracle_answer_negative_is_exploitable_and_guarded_is_not():
    vuln = _run(OracleAnswerNegative)
    guard = _run(GuardedOracleAnswerNegative)
    assert vuln.failures, "a complete round storing a negative answer must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "price-never-negative" for f in vuln.failures)
    assert guard.failures == [], "a sign check must refuse the answer"


def test_withdraw_zero_owner_is_exploitable_and_guarded_is_not():
    vuln = _run(WithdrawZeroOwner)
    guard = _run(GuardedWithdrawZeroOwner)
    assert vuln.failures, "a withdraw that burns shares for address(0) must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "no-burn-on-withdraw" for f in vuln.failures)
    assert guard.failures == [], "an owner check must stop the burn"


def test_each_pair_differs_only_in_the_control():
    st = LiquidateZeroSeize().reset()
    assert LiquidateZeroSeize()._rejects_zero_seize(st, 0) is False
    assert GuardedLiquidateZeroSeize()._rejects_zero_seize(st, 0) is True
    st2 = OracleAnswerNegative().reset()
    assert OracleAnswerNegative()._rejects_negative(st2, -1) is False
    assert GuardedOracleAnswerNegative()._rejects_negative(st2, -1) is True
    st3 = WithdrawZeroOwner().reset()
    assert WithdrawZeroOwner()._rejects_zero_owner(st3, "address(0)") is False
    assert GuardedWithdrawZeroOwner()._rejects_zero_owner(st3, "address(0)") is True


def test_pairs_are_registered_and_in_the_differential_catalogue():
    for name, cls in [
        ("lending-liquidate-zero-seize", LiquidateZeroSeize),
        ("oracle-answer-negative", OracleAnswerNegative),
        ("vault-withdraw-zero-owner", WithdrawZeroOwner),
    ]:
        assert isinstance(make_target(name), cls)
    named = {(v, g) for v, g, _ in DIFFERENTIAL_PAIRS}
    for pair in [
        ("lending-liquidate-zero-seize", "lending-liquidate-zero-seize-guarded"),
        ("oracle-answer-negative", "oracle-answer-negative-guarded"),
        ("vault-withdraw-zero-owner", "vault-withdraw-zero-owner-guarded"),
    ]:
        assert pair in named, f"{pair} is registered but not in DIFFERENTIAL_PAIRS"


def test_categories_list_the_mapped_new_pairs():
    cov = {c.category: c for c in coverage_report()}
    assert "lending-liquidate-zero-seize" in cov["liquidation-bypass"].targets
    assert "oracle-answer-negative" in cov["oracle-manipulation"].targets
    assert "vault-withdraw-zero-owner" in cov["accounting-manipulation"].targets
