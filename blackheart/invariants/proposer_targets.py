"""Executable targets for three more universal attack classes.

Each ships a **vulnerable** variant (a real, attacker-reachable invariant
violation) and a **guarded** variant that restores exactly one control. All are
engine fixtures -- deterministic, no I/O, no network, no real funds.

  * ``governance-proposer-zero`` -- a proposal with ``proposer == address(0)``
    is created by nobody. Distinct from the zero executor / zero quorum pairs:
    the *proposer*.
  * ``erc20-approve-zero`` -- an approve to ``address(0)`` burns the allowance.
    Distinct from the approve-to-self pair: the *zero spender*.
  * ``staking-claim-zero-receiver`` -- a claim to ``address(0)`` burns the
    reward. Distinct from the claim-without-stake / zero-stake pairs: the
    *receiver*.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


# --------------------------------------------------------------------------- #
# 1. Governance proposer zero -- a proposal created by nobody
# --------------------------------------------------------------------------- #

@dataclass
class ProposerState:
    proposer: str = "address(0)"
    created: bool = False


class ProposerZero(PureState, Target):
    """A governor that creates a proposal from address(0)."""

    name = "governance-proposer-zero"
    ACTORS = ["attacker"]

    def reset(self) -> ProposerState:
        return ProposerState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("propose", self.ACTORS, {}, weight=5,
                   description="propose from address(0)"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _rejects_no_proposer(self, st: ProposerState) -> bool:
        """Vulnerable: no proposer check, so the proposal is created."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "proposer-required",
                "a proposal is never created by address(0)",
                lambda st: not st.created,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: ProposerState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "propose" or st.created:
            return
        if self._rejects_no_proposer(st):
            return
        st.created = True

    def snapshot(self, st: ProposerState) -> dict[str, Any]:
        return {"proposer": st.proposer, "created": st.created}


class GuardedProposerZero(ProposerZero):
    """Same governor, but an unset proposer refuses the proposal."""

    name = "governance-proposer-zero-guarded"

    def _rejects_no_proposer(self, st: ProposerState) -> bool:
        return st.proposer == "address(0)"


# --------------------------------------------------------------------------- #
# 2. ERC20 approve to address(0) -- the allowance is burned
# --------------------------------------------------------------------------- #

@dataclass
class ApproveZeroState:
    attacker_allowance: int = 1000
    burned_allowance: int = 0


class ApproveZero(PureState, Target):
    """A token that lets an approve target address(0)."""

    name = "erc20-approve-zero"
    ACTORS = ["attacker"]

    def reset(self) -> ApproveZeroState:
        return ApproveZeroState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("approve", self.ACTORS, {}, weight=5,
                   description="approve address(0)"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _rejects_zero_spender(self, st: ApproveZeroState, spender: str) -> bool:
        """Vulnerable: no check, so the allowance is set to the zero address."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "no-approve-to-zero",
                "an approve never sets an allowance to address(0)",
                lambda st: st.burned_allowance == 0,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: ApproveZeroState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "approve":
            return
        spender = "address(0)"
        if self._rejects_zero_spender(st, spender):
            return
        st.attacker_allowance -= 100
        st.burned_allowance += 100

    def snapshot(self, st: ApproveZeroState) -> dict[str, Any]:
        return {
            "attacker_allowance": st.attacker_allowance,
            "burned_allowance": st.burned_allowance,
        }


class GuardedApproveZero(ApproveZero):
    """Same token, but an approve to address(0) is refused."""

    name = "erc20-approve-zero-guarded"

    def _rejects_zero_spender(self, st: ApproveZeroState, spender: str) -> bool:
        return spender == "address(0)"


# --------------------------------------------------------------------------- #
# 3. Staking claim to address(0) -- the reward is burned
# --------------------------------------------------------------------------- #

@dataclass
class ClaimReceiverState:
    attacker_rewards: int = 1000
    burned_rewards: int = 0


class ClaimZeroReceiver(PureState, Target):
    """A staking pool that pays a claim to address(0)."""

    name = "staking-claim-zero-receiver"
    ACTORS = ["attacker"]

    def reset(self) -> ClaimReceiverState:
        return ClaimReceiverState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("claim", self.ACTORS, {}, weight=5,
                   description="claim to address(0)"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _rejects_zero_receiver(self, st: ClaimReceiverState, receiver: str) -> bool:
        """Vulnerable: no check, so the reward is burned."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "no-burn-on-claim",
                "a claim never pays address(0)",
                lambda st: st.burned_rewards == 0,
                severity_if_broken="high",
            ),
        ]

    def step(
        self, st: ClaimReceiverState, op: str, actor: str, params: dict[str, Any]
    ) -> None:
        if op != "claim":
            return
        receiver = "address(0)"
        if self._rejects_zero_receiver(st, receiver):
            return
        st.attacker_rewards -= 100
        st.burned_rewards += 100

    def snapshot(self, st: ClaimReceiverState) -> dict[str, Any]:
        return {
            "attacker_rewards": st.attacker_rewards,
            "burned_rewards": st.burned_rewards,
        }


class GuardedClaimZeroReceiver(ClaimZeroReceiver):
    """Same pool, but a claim to address(0) is refused."""

    name = "staking-claim-zero-receiver-guarded"

    def _rejects_zero_receiver(self, st: ClaimReceiverState, receiver: str) -> bool:
        return receiver == "address(0)"
