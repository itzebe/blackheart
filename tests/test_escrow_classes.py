"""Tests for delegatecall-loop-reentrancy, staking-unstake-without-stake and
escrow-release-wrong-party.

Same non-vacuity discipline as every other pair: the vulnerable target yields an
attacker-reachable invariant violation and the guarded target yields none,
differing in exactly one control.
"""

from __future__ import annotations

from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.coverage import coverage_report
from blackheart.invariants.escrow_targets import (
    DelegatecallLoopReentrancy,
    EscrowReleaseWrongParty,
    GuardedDelegatecallLoopReentrancy,
    GuardedEscrowReleaseWrongParty,
    GuardedUnstakeWithoutStake,
    UnstakeWithoutStake,
)
from blackheart.invariants.registry import DIFFERENTIAL_PAIRS, make_target


def _run(cls, runs=500, steps=10):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


def test_delegatecall_loop_reentrancy_is_exploitable_and_guarded_is_not():
    vuln = _run(DelegatecallLoopReentrancy)
    guard = _run(GuardedDelegatecallLoopReentrancy)
    assert vuln.failures, "a re-entered delegatecall loop must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "attacker-cannot-exceed-vault" for f in vuln.failures)
    assert guard.failures == [], "a reentrancy guard must stop the extra payment"


def test_unstake_without_stake_is_exploitable_and_guarded_is_not():
    vuln = _run(UnstakeWithoutStake)
    guard = _run(GuardedUnstakeWithoutStake)
    assert vuln.failures, "an unstake without a prior stake must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "unstake-requires-stake" for f in vuln.failures)
    assert guard.failures == [], "a stake check must refuse the unstake"


def test_escrow_release_wrong_party_is_exploitable_and_guarded_is_not():
    vuln = _run(EscrowReleaseWrongParty)
    guard = _run(GuardedEscrowReleaseWrongParty)
    assert vuln.failures, "a release to a non-beneficiary must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "escrow-to-beneficiary" for f in vuln.failures)
    assert guard.failures == [], "paying the beneficiary must hold"


def test_each_pair_differs_only_in_the_control():
    st = DelegatecallLoopReentrancy().reset()
    assert DelegatecallLoopReentrancy()._reentrancy_guard(st) is False
    assert GuardedDelegatecallLoopReentrancy()._reentrancy_guard(st) is True
    st2 = UnstakeWithoutStake().reset()
    assert UnstakeWithoutStake()._requires_stake(st2) is False
    assert GuardedUnstakeWithoutStake()._requires_stake(st2) is True
    st3 = EscrowReleaseWrongParty().reset()
    assert EscrowReleaseWrongParty()._pays_beneficiary(st3) is False
    assert GuardedEscrowReleaseWrongParty()._pays_beneficiary(st3) is True


def test_pairs_are_registered_and_in_the_differential_catalogue():
    for name, cls in [
        ("delegatecall-loop-reentrancy", DelegatecallLoopReentrancy),
        ("staking-unstake-without-stake", UnstakeWithoutStake),
        ("escrow-release-wrong-party", EscrowReleaseWrongParty),
    ]:
        assert isinstance(make_target(name), cls)
    named = {(v, g) for v, g, _ in DIFFERENTIAL_PAIRS}
    for pair in [
        ("delegatecall-loop-reentrancy", "delegatecall-loop-reentrancy-guarded"),
        ("staking-unstake-without-stake", "staking-unstake-without-stake-guarded"),
        ("escrow-release-wrong-party", "escrow-release-wrong-party-guarded"),
    ]:
        assert pair in named, f"{pair} is registered but not in DIFFERENTIAL_PAIRS"


def test_categories_list_the_mapped_new_pairs():
    cov = {c.category: c for c in coverage_report()}
    assert "delegatecall-loop-reentrancy" in cov["callback-reentrancy"].targets
    assert "staking-unstake-without-stake" in cov["reward-manipulation"].targets
