"""Executable targets for three more universal attack classes.

Each ships a **vulnerable** variant (a real, attacker-reachable invariant
violation) and a **guarded** variant that restores exactly one control. All are
engine fixtures -- deterministic, no I/O, no network, no real funds.

  * ``delegatecall-loop-reentrancy`` -- a loop delegatecalls each target and one
    target re-enters the loop, so it pays one extra time. Distinct from the
    callback/ERC721/ERC1155 reentrancy pairs: this is the *loop*.
  * ``staking-unstake-without-stake`` -- ``unstake`` never checks a prior stake,
    so an attacker drains the pool with no stake. Distinct from
    ``reward-double-claim`` (a claim that never zeroes) and the reward-debt pair:
    this is the *missing stake*.
  * ``escrow-release-wrong-party`` -- ``release`` pays ``msg.sender`` instead of
    the beneficiary, so the caller takes the escrow. Distinct from
    ``settlement-refund-replay`` (a replayed refund): this is the *wrong party*.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


# --------------------------------------------------------------------------- #
# 1. Delegatecall loop reentrancy -- a loop re-entered by one target
# --------------------------------------------------------------------------- #

@dataclass
class LoopState:
    processed: int = 0
    vault_balance: int = 1000
    attacker_balance: int = 0


class DelegatecallLoopReentrancy(PureState, Target):
    """A loop that delegatecalls each target with no reentrancy guard."""

    name = "delegatecall-loop-reentrancy"
    ACTORS = ["attacker"]

    def reset(self) -> LoopState:
        return LoopState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("process_all", self.ACTORS, {}, weight=5,
                   description="delegatecall each target in a loop"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _reentrancy_guard(self, st: LoopState) -> bool:
        """Vulnerable: no reentrancy guard, so the loop is re-entered."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "attacker-cannot-exceed-vault",
                "the attacker never extracts more than the vault holds",
                lambda st: st.attacker_balance <= 1000,
                severity_if_broken="critical",
            ),
        ]

    def step(self, st: LoopState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "process_all" or st.processed > 0:
            return
        for _ in range(2):
            st.processed += 1
            st.attacker_balance += 500
        if not self._reentrancy_guard(st):
            st.attacker_balance += 500
        st.vault_balance = 0

    def snapshot(self, st: LoopState) -> dict[str, Any]:
        return {
            "processed": st.processed,
            "vault_balance": st.vault_balance,
            "attacker_balance": st.attacker_balance,
        }


class GuardedDelegatecallLoopReentrancy(DelegatecallLoopReentrancy):
    """Same loop, but a reentrancy guard stops the extra payment."""

    name = "delegatecall-loop-reentrancy-guarded"

    def _reentrancy_guard(self, st: LoopState) -> bool:
        return True


# --------------------------------------------------------------------------- #
# 2. Staking unstake without stake -- no prior stake is required
# --------------------------------------------------------------------------- #

@dataclass
class UnstakeState:
    staked: int = 0
    attacker_balance: int = 0


class UnstakeWithoutStake(PureState, Target):
    """A staking pool whose unstake never checks a prior stake."""

    name = "staking-unstake-without-stake"
    ACTORS = ["attacker"]

    def reset(self) -> UnstakeState:
        return UnstakeState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("unstake", self.ACTORS, {}, weight=5,
                   description="unstake without a prior stake"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _requires_stake(self, st: UnstakeState) -> bool:
        """Vulnerable: no stake is required."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "unstake-requires-stake",
                "the attacker never unstakes without a prior stake",
                lambda st: st.attacker_balance == 0,
                severity_if_broken="critical",
            ),
        ]

    def step(self, st: UnstakeState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "unstake":
            return
        if self._requires_stake(st) and st.staked <= 0:
            return
        st.attacker_balance += 100
        st.staked = max(0, st.staked - 100)

    def snapshot(self, st: UnstakeState) -> dict[str, Any]:
        return {"staked": st.staked, "attacker_balance": st.attacker_balance}


class GuardedUnstakeWithoutStake(UnstakeWithoutStake):
    """Same pool, but an unstake requires a prior stake."""

    name = "staking-unstake-without-stake-guarded"

    def _requires_stake(self, st: UnstakeState) -> bool:
        return True


# --------------------------------------------------------------------------- #
# 3. Escrow release wrong party -- pays msg.sender, not the beneficiary
# --------------------------------------------------------------------------- #

@dataclass
class EscrowState:
    escrow_balance: int = 1000
    attacker_balance: int = 0


class EscrowReleaseWrongParty(PureState, Target):
    """An escrow whose release pays the caller instead of the beneficiary."""

    name = "escrow-release-wrong-party"
    ACTORS = ["attacker"]

    def reset(self) -> EscrowState:
        return EscrowState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("release", self.ACTORS, {}, weight=5,
                   description="release the escrow"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _pays_beneficiary(self, st: EscrowState) -> bool:
        """Vulnerable: the release pays msg.sender."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "escrow-to-beneficiary",
                "the escrow is never released to a non-beneficiary",
                lambda st: st.attacker_balance == 0,
                severity_if_broken="critical",
            ),
        ]

    def step(self, st: EscrowState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "release" or st.escrow_balance == 0:
            return
        if self._pays_beneficiary(st):
            st.escrow_balance = 0
        else:
            st.attacker_balance += st.escrow_balance
            st.escrow_balance = 0

    def snapshot(self, st: EscrowState) -> dict[str, Any]:
        return {
            "escrow_balance": st.escrow_balance,
            "attacker_balance": st.attacker_balance,
        }


class GuardedEscrowReleaseWrongParty(EscrowReleaseWrongParty):
    """Same escrow, but the release pays the beneficiary."""

    name = "escrow-release-wrong-party-guarded"

    def _pays_beneficiary(self, st: EscrowState) -> bool:
        return True
