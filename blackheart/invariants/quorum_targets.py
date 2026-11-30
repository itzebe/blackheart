"""Executable targets for three more universal attack classes.

Each ships a **vulnerable** variant (a real, attacker-reachable invariant
violation) and a **guarded** variant that restores exactly one control. All are
engine fixtures -- deterministic, no I/O, no network, no real funds.

  * ``vault-withdraw-zero-receiver`` -- a withdraw to ``address(0)`` burns shares.
    Distinct from the zero-receiver *deposit*: the *withdraw* side.
  * ``governance-quorum-zero`` -- a proposal with ``quorum == 0`` passes with no
    votes. Distinct from the zero voting period / unset ETA / no-timelock
    pairs: the *quorum*.
  * ``erc20-approve-self-contract`` -- an approve to ``address(this)`` grants the
    contract an allowance over itself. Distinct from the transfer-to-self pair:
    the *allowance*.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


# --------------------------------------------------------------------------- #
# 1. Vault withdraw to a zero receiver -- shares burned to address(0)
# --------------------------------------------------------------------------- #

@dataclass
class WithdrawReceiverState:
    attacker_shares: int = 1000
    burned_shares: int = 0
    attacker_balance: int = 0


class WithdrawZeroReceiver(PureState, Target):
    """A vault that burns shares for a withdraw to address(0)."""

    name = "vault-withdraw-zero-receiver"
    ACTORS = ["attacker"]

    def reset(self) -> WithdrawReceiverState:
        return WithdrawReceiverState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("withdraw", self.ACTORS, {}, weight=5,
                   description="withdraw to address(0)"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _rejects_zero_receiver(self, st: WithdrawReceiverState, receiver: str) -> bool:
        """Vulnerable: a zero receiver is accepted, so the shares are burned."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "no-burn-on-withdraw",
                "a withdraw never burns shares to address(0)",
                lambda st: st.burned_shares == 0,
                severity_if_broken="high",
            ),
        ]

    def step(
        self, st: WithdrawReceiverState, op: str, actor: str, params: dict[str, Any]
    ) -> None:
        if op != "withdraw":
            return
        receiver = "address(0)"
        if self._rejects_zero_receiver(st, receiver):
            return
        st.attacker_shares -= 100
        st.burned_shares += 100

    def snapshot(self, st: WithdrawReceiverState) -> dict[str, Any]:
        return {
            "attacker_shares": st.attacker_shares,
            "burned_shares": st.burned_shares,
            "attacker_balance": st.attacker_balance,
        }


class GuardedWithdrawZeroReceiver(WithdrawZeroReceiver):
    """Same vault, but a withdraw to address(0) is refused."""

    name = "vault-withdraw-zero-receiver-guarded"

    def _rejects_zero_receiver(self, st: WithdrawReceiverState, receiver: str) -> bool:
        return receiver == "address(0)"


# --------------------------------------------------------------------------- #
# 2. Governance quorum zero -- a proposal passes with no quorum
# --------------------------------------------------------------------------- #

@dataclass
class QuorumState:
    quorum: int = 0
    votes: int = 0
    passed: bool = False


class QuorumZero(PureState, Target):
    """A governor that passes a proposal with a zero quorum."""

    name = "governance-quorum-zero"
    ACTORS = ["attacker"]

    def reset(self) -> QuorumState:
        return QuorumState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("vote", self.ACTORS, {}, weight=5,
                   description="pass a proposal with quorum == 0"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _rejects_no_quorum(self, st: QuorumState) -> bool:
        """Vulnerable: no quorum check, so the proposal passes."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "quorum-required",
                "a proposal never passes without a quorum",
                lambda st: not st.passed,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: QuorumState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "vote" or st.passed:
            return
        if self._rejects_no_quorum(st):
            return
        st.passed = True

    def snapshot(self, st: QuorumState) -> dict[str, Any]:
        return {"quorum": st.quorum, "votes": st.votes, "passed": st.passed}


class GuardedQuorumZero(QuorumZero):
    """Same governor, but a zero quorum refuses the proposal."""

    name = "governance-quorum-zero-guarded"

    def _rejects_no_quorum(self, st: QuorumState) -> bool:
        return st.quorum <= 0


# --------------------------------------------------------------------------- #
# 3. ERC20 approve to the contract itself -- a self-allowance
# --------------------------------------------------------------------------- #

@dataclass
class ApproveState:
    contract_allowance: int = 0
    attacker_balance: int = 1000


class ApproveSelfContract(PureState, Target):
    """A token that lets the contract approve itself."""

    name = "erc20-approve-self-contract"
    ACTORS = ["attacker"]

    def reset(self) -> ApproveState:
        return ApproveState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("approve", self.ACTORS, {}, weight=5,
                   description="approve address(this)"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _rejects_self_contract(self, st: ApproveState, spender: str) -> bool:
        """Vulnerable: no check, so the contract gets an allowance over itself."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "no-self-allowance",
                "an approve never grants the contract an allowance over itself",
                lambda st: st.contract_allowance == 0,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: ApproveState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "approve":
            return
        spender = "address(this)"
        if self._rejects_self_contract(st, spender):
            return
        st.contract_allowance += 100

    def snapshot(self, st: ApproveState) -> dict[str, Any]:
        return {
            "contract_allowance": st.contract_allowance,
            "attacker_balance": st.attacker_balance,
        }


class GuardedApproveSelfContract(ApproveSelfContract):
    """Same token, but an approve to address(this) is refused."""

    name = "erc20-approve-self-contract-guarded"

    def _rejects_self_contract(self, st: ApproveState, spender: str) -> bool:
        return spender == "address(this)"
