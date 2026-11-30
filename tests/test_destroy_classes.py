"""Tests for selfdestruct-forced-balance, erc1155-batch-reentrancy and
governance-no-timelock.

Same non-vacuity discipline as every other pair: the vulnerable target yields an
attacker-reachable invariant violation and the guarded target yields none,
differing in exactly one control.
"""

from __future__ import annotations

from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.coverage import coverage_report
from blackheart.invariants.destroy_targets import (
    ERC1155BatchReentrancy,
    GuardedERC1155BatchReentrancy,
    GuardedNoTimelock,
    GuardedSelfdestructForcedBalance,
    NoTimelock,
    SelfdestructForcedBalance,
)
from blackheart.invariants.registry import DIFFERENTIAL_PAIRS, make_target


def _run(cls, runs=500, steps=10):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


def test_selfdestruct_forced_balance_is_exploitable_and_guarded_is_not():
    vuln = _run(SelfdestructForcedBalance)
    guard = _run(GuardedSelfdestructForcedBalance)
    assert vuln.failures, "a forced-balance share inflation must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "redemption-not-inflated" for f in vuln.failures)
    assert guard.failures == [], "a tracked deposit must ignore the forced balance"


def test_erc1155_batch_reentrancy_is_exploitable_and_guarded_is_not():
    vuln = _run(ERC1155BatchReentrancy)
    guard = _run(GuardedERC1155BatchReentrancy)
    assert vuln.failures, "a batch redeem that pays per item must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "attacker-cannot-exceed-vault" for f in vuln.failures)
    assert guard.failures == [], "paying once for the batch must stop the over-payment"


def test_governance_no_timelock_is_exploitable_and_guarded_is_not():
    vuln = _run(NoTimelock)
    guard = _run(GuardedNoTimelock)
    assert vuln.failures, "a proposal that executes with no delay must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "proposal-delay-honoured" for f in vuln.failures)
    assert guard.failures == [], "a real delay must block the immediate execution"


def test_each_pair_differs_only_in_the_control():
    st = SelfdestructForcedBalance().reset()
    assert SelfdestructForcedBalance()._may_force(st) is True
    assert GuardedSelfdestructForcedBalance()._may_force(st) is False
    st2 = ERC1155BatchReentrancy().reset()
    assert ERC1155BatchReentrancy()._pays_per_item(st2) is True
    assert GuardedERC1155BatchReentrancy()._pays_per_item(st2) is False
    st3 = NoTimelock().reset()
    assert NoTimelock()._timelock_elapsed(st3) is True
    assert GuardedNoTimelock()._timelock_elapsed(st3) is False


def test_pairs_are_registered_and_in_the_differential_catalogue():
    for name, cls in [
        ("selfdestruct-forced-balance", SelfdestructForcedBalance),
        ("erc1155-batch-reentrancy", ERC1155BatchReentrancy),
        ("governance-no-timelock", NoTimelock),
    ]:
        assert isinstance(make_target(name), cls)
    named = {(v, g) for v, g, _ in DIFFERENTIAL_PAIRS}
    for pair in [
        ("selfdestruct-forced-balance", "selfdestruct-forced-balance-guarded"),
        ("erc1155-batch-reentrancy", "erc1155-batch-reentrancy-guarded"),
        ("governance-no-timelock", "governance-no-timelock-guarded"),
    ]:
        assert pair in named, f"{pair} is registered but not in DIFFERENTIAL_PAIRS"


def test_categories_list_the_mapped_new_pairs():
    cov = {c.category: c for c in coverage_report()}
    assert "erc1155-batch-reentrancy" in cov["callback-reentrancy"].targets
    assert "governance-no-timelock" in cov["governance-manipulation"].targets
