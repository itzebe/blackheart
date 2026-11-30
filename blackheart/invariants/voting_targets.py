"""Executable targets for three more universal attack classes.

Each ships a **vulnerable** variant (a real, attacker-reachable invariant
violation) and a **guarded** variant that restores exactly one control. All are
engine fixtures -- deterministic, no I/O, no network, no real funds.

  * ``erc20-transfer-self-contract`` -- a transfer to ``address(this)`` parks the
    tokens in the contract. Distinct from the zero-address burn / self transfer
    pairs: the *contract itself*.
  * ``staking-claim-zero-stake`` -- a claim with no stake pays out. Distinct from
    the reward-double-claim / cliff pairs: the *missing stake*.
  * ``governance-voting-period-zero`` -- a proposal with ``votingPeriod == 0``
    executes immediately. Distinct from ``governance-no-timelock`` (a skipped
    delay) and ``governance-eta-zero`` (an unset ETA): the *voting window*.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


# --------------------------------------------------------------------------- #
# 1. ERC20 transfer to the contract itself -- tokens parked
# --------------------------------------------------------------------------- #

@dataclass
class SelfContractState:
    attacker_balance: int = 1000
    contract_balance: int = 0


class TransferToSelfContract(PureState, Target):
    """A token whose transfer to address(this) parks the balance."""

    name = "erc20-transfer-self-contract"
    ACTORS = ["attacker"]

    def reset(self) -> SelfContractState:
        return SelfContractState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("transfer", self.ACTORS, {}, weight=5,
                   description="transfer to address(this)"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _rejects_self_contract(self, st: SelfContractState, to: str) -> bool:
        """Vulnerable: no check, so the tokens are parked in the contract."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "no-tokens-stuck",
                "a transfer never parks tokens in the contract",
                lambda st: st.contract_balance == 0,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: SelfContractState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "transfer":
            return
        to = "address(this)"
        if self._rejects_self_contract(st, to):
            return
        st.attacker_balance -= 100
        st.contract_balance += 100

    def snapshot(self, st: SelfContractState) -> dict[str, Any]:
        return {
            "attacker_balance": st.attacker_balance,
            "contract_balance": st.contract_balance,
        }


class GuardedTransferToSelfContract(TransferToSelfContract):
    """Same token, but a transfer to address(this) is refused."""

    name = "erc20-transfer-self-contract-guarded"

    def _rejects_self_contract(self, st: SelfContractState, to: str) -> bool:
        return to == "address(this)"


# --------------------------------------------------------------------------- #
# 2. Staking claim with zero stake -- a claim with no stake pays out
# --------------------------------------------------------------------------- #

@dataclass
class ClaimStakeState:
    staked: int = 0
    accrued: int = 100
    attacker_balance: int = 0


class ClaimZeroStake(PureState, Target):
    """A staking pool that pays a claim with no stake."""

    name = "staking-claim-zero-stake"
    ACTORS = ["attacker"]

    def reset(self) -> ClaimStakeState:
        return ClaimStakeState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("claim", self.ACTORS, {}, weight=5,
                   description="claim with no stake"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _rejects_no_stake(self, st: ClaimStakeState) -> bool:
        """Vulnerable: no stake check, so the claim pays out."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "no-claim-without-stake",
                "a claim with no stake pays nothing",
                lambda st: st.attacker_balance == 0,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: ClaimStakeState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "claim":
            return
        if self._rejects_no_stake(st):
            return
        st.attacker_balance += st.accrued
        st.accrued = 0

    def snapshot(self, st: ClaimStakeState) -> dict[str, Any]:
        return {
            "staked": st.staked,
            "accrued": st.accrued,
            "attacker_balance": st.attacker_balance,
        }


class GuardedClaimZeroStake(ClaimZeroStake):
    """Same pool, but a claim with no stake is refused."""

    name = "staking-claim-zero-stake-guarded"

    def _rejects_no_stake(self, st: ClaimStakeState) -> bool:
        return st.staked <= 0


# --------------------------------------------------------------------------- #
# 3. Governance voting period zero -- a proposal with no voting window
# --------------------------------------------------------------------------- #

@dataclass
class VotingState:
    voting_period: int = 0
    executed: bool = False


class VotingPeriodZero(PureState, Target):
    """A governor that executes a proposal with a zero voting period."""

    name = "governance-voting-period-zero"
    ACTORS = ["attacker"]

    def reset(self) -> VotingState:
        return VotingState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("execute", self.ACTORS, {}, weight=5,
                   description="execute with votingPeriod == 0"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _rejects_no_voting(self, st: VotingState) -> bool:
        """Vulnerable: no voting-period check, so the proposal executes."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "voting-period-required",
                "a proposal never executes without a voting period",
                lambda st: not st.executed,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: VotingState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "execute" or st.executed:
            return
        if self._rejects_no_voting(st):
            return
        st.executed = True

    def snapshot(self, st: VotingState) -> dict[str, Any]:
        return {"voting_period": st.voting_period, "executed": st.executed}


class GuardedVotingPeriodZero(VotingPeriodZero):
    """Same governor, but a zero voting period refuses execution."""

    name = "governance-voting-period-zero-guarded"

    def _rejects_no_voting(self, st: VotingState) -> bool:
        return st.voting_period <= 0
