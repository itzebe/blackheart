"""Tests for erc20-transfer-self-contract, staking-claim-zero-stake and
governance-voting-period-zero.

Same non-vacuity discipline as every other pair: the vulnerable target yields an
attacker-reachable invariant violation and the guarded target yields none,
differing in exactly one control.
"""

from __future__ import annotations

from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.coverage import coverage_report
from blackheart.invariants.registry import DIFFERENTIAL_PAIRS, make_target
from blackheart.invariants.voting_targets import (
    ClaimZeroStake,
    GuardedClaimZeroStake,
    GuardedTransferToSelfContract,
    GuardedVotingPeriodZero,
    TransferToSelfContract,
    VotingPeriodZero,
)


def _run(cls, runs=500, steps=10):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


def test_transfer_to_self_contract_is_exploitable_and_guarded_is_not():
    vuln = _run(TransferToSelfContract)
    guard = _run(GuardedTransferToSelfContract)
    assert vuln.failures, "a transfer to address(this) that parks tokens must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "no-tokens-stuck" for f in vuln.failures)
    assert guard.failures == [], "a self-contract refusal must hold"


def test_claim_zero_stake_is_exploitable_and_guarded_is_not():
    vuln = _run(ClaimZeroStake)
    guard = _run(GuardedClaimZeroStake)
    assert vuln.failures, "a claim with no stake must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "no-claim-without-stake" for f in vuln.failures)
    assert guard.failures == [], "a stake check must stop the claim"


def test_voting_period_zero_is_exploitable_and_guarded_is_not():
    vuln = _run(VotingPeriodZero)
    guard = _run(GuardedVotingPeriodZero)
    assert vuln.failures, "a proposal with a zero voting period must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "voting-period-required" for f in vuln.failures)
    assert guard.failures == [], "a voting-period check must refuse execution"


def test_each_pair_differs_only_in_the_control():
    st = TransferToSelfContract().reset()
    assert TransferToSelfContract()._rejects_self_contract(st, "address(this)") is False
    assert GuardedTransferToSelfContract()._rejects_self_contract(st, "address(this)") is True
    st2 = ClaimZeroStake().reset()
    assert ClaimZeroStake()._rejects_no_stake(st2) is False
    assert GuardedClaimZeroStake()._rejects_no_stake(st2) is True
    st3 = VotingPeriodZero().reset()
    assert VotingPeriodZero()._rejects_no_voting(st3) is False
    assert GuardedVotingPeriodZero()._rejects_no_voting(st3) is True


def test_pairs_are_registered_and_in_the_differential_catalogue():
    for name, cls in [
        ("erc20-transfer-self-contract", TransferToSelfContract),
        ("staking-claim-zero-stake", ClaimZeroStake),
        ("governance-voting-period-zero", VotingPeriodZero),
    ]:
        assert isinstance(make_target(name), cls)
    named = {(v, g) for v, g, _ in DIFFERENTIAL_PAIRS}
    for pair in [
        ("erc20-transfer-self-contract", "erc20-transfer-self-contract-guarded"),
        ("staking-claim-zero-stake", "staking-claim-zero-stake-guarded"),
        ("governance-voting-period-zero", "governance-voting-period-zero-guarded"),
    ]:
        assert pair in named, f"{pair} is registered but not in DIFFERENTIAL_PAIRS"


def test_categories_list_the_mapped_new_pairs():
    cov = {c.category: c for c in coverage_report()}
    assert "erc20-transfer-self-contract" in cov["silent-transfer-failure"].targets
    assert "staking-claim-zero-stake" in cov["reward-manipulation"].targets
    assert "governance-voting-period-zero" in cov["governance-manipulation"].targets
