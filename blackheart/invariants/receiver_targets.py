"""Executable targets for three more universal attack classes.

Each ships a **vulnerable** variant (a real, attacker-reachable invariant
violation) and a **guarded** variant that restores exactly one control. All are
engine fixtures -- deterministic, no I/O, no network, no real funds.

  * ``vault-deposit-zero-receiver`` -- a deposit to ``address(0)`` mints shares
    that can never be redeemed. Distinct from the zero-asset deposit: the
    *receiver*.
  * ``erc20-self-transfer`` -- a ``transferFrom`` with ``from == to`` mints a
    balance. Distinct from the zero-address burn / fee-on-transfer pairs: the
    *self transfer*.
  * ``lending-borrow-zero`` -- a borrow of ``amount == 0`` still pays out.
    Distinct from the zero-deposit / zero-withdraw pairs: the *zero borrow*.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


# --------------------------------------------------------------------------- #
# 1. Vault deposit to a zero receiver -- shares minted to address(0)
# --------------------------------------------------------------------------- #

@dataclass
class ReceiverState:
    attacker_balance: int = 1000
    total_shares: int = 1000
    burned_shares: int = 0


class DepositZeroReceiver(PureState, Target):
    """A vault that mints shares to address(0), burning them."""

    name = "vault-deposit-zero-receiver"
    ACTORS = ["attacker"]

    def reset(self) -> ReceiverState:
        return ReceiverState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("deposit", self.ACTORS, {}, weight=5,
                   description="deposit to address(0)"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _rejects_receiver(self, st: ReceiverState, receiver: str) -> bool:
        """Vulnerable: a zero receiver is accepted (not refused)."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "no-burn-on-deposit",
                "a deposit never mints shares to address(0)",
                lambda st: st.burned_shares == 0,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: ReceiverState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "deposit":
            return
        receiver = "address(0)"
        if self._rejects_receiver(st, receiver):
            return
        st.attacker_balance -= 100
        st.total_shares += 100
        st.burned_shares += 100

    def snapshot(self, st: ReceiverState) -> dict[str, Any]:
        return {
            "attacker_balance": st.attacker_balance,
            "total_shares": st.total_shares,
            "burned_shares": st.burned_shares,
        }


class GuardedDepositZeroReceiver(DepositZeroReceiver):
    """Same vault, but a deposit to address(0) is refused."""

    name = "vault-deposit-zero-receiver-guarded"

    def _rejects_receiver(self, st: ReceiverState, receiver: str) -> bool:
        return receiver == "address(0)"


# --------------------------------------------------------------------------- #
# 2. ERC20 self transfer -- a transferFrom with from == to mints
# --------------------------------------------------------------------------- #

@dataclass
class SelfTransferState:
    attacker_balance: int = 1000
    total_supply: int = 1000


class SelfTransfer(PureState, Target):
    """A token whose self-transfer mints a balance out of thin air."""

    name = "erc20-self-transfer"
    ACTORS = ["attacker"]

    def reset(self) -> SelfTransferState:
        return SelfTransferState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("transfer_from", self.ACTORS, {}, weight=5,
                   description="transferFrom from == to"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _skips_self_transfer(self, st: SelfTransferState, from_: str, to: str) -> bool:
        """Vulnerable: no from == to check, so the balance is minted."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "supply-unchanged",
                "a self-transfer never changes the supply",
                lambda st: st.total_supply == 1000,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: SelfTransferState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "transfer_from":
            return
        from_, to = "attacker", "attacker"
        if self._skips_self_transfer(st, from_, to):
            return
        st.attacker_balance += 100
        st.total_supply += 100

    def snapshot(self, st: SelfTransferState) -> dict[str, Any]:
        return {
            "attacker_balance": st.attacker_balance,
            "total_supply": st.total_supply,
        }


class GuardedSelfTransfer(SelfTransfer):
    """Same token, but a from == to transfer is a no-op."""

    name = "erc20-self-transfer-guarded"

    def _skips_self_transfer(self, st: SelfTransferState, from_: str, to: str) -> bool:
        return from_ == to


# --------------------------------------------------------------------------- #
# 3. Lending borrow zero -- a zero borrow still pays out
# --------------------------------------------------------------------------- #

@dataclass
class BorrowState:
    attacker_debt: int = 0
    attacker_balance: int = 0


class BorrowZero(PureState, Target):
    """A lending market that pays out for a zero borrow."""

    name = "lending-borrow-zero"
    ACTORS = ["attacker"]

    def reset(self) -> BorrowState:
        return BorrowState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("borrow", self.ACTORS, {}, weight=5, description="borrow zero"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _rejects_zero(self, st: BorrowState, amount: int) -> bool:
        """Vulnerable: no zero check, so the borrow pays out."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "zero-borrow-pays-nothing",
                "a zero borrow pays nothing",
                lambda st: st.attacker_balance == 0,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: BorrowState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "borrow":
            return
        amount = 0
        if self._rejects_zero(st, amount):
            return
        st.attacker_debt += 1
        st.attacker_balance += 100

    def snapshot(self, st: BorrowState) -> dict[str, Any]:
        return {
            "attacker_debt": st.attacker_debt,
            "attacker_balance": st.attacker_balance,
        }


class GuardedBorrowZero(BorrowZero):
    """Same market, but a zero borrow is refused."""

    name = "lending-borrow-zero-guarded"

    def _rejects_zero(self, st: BorrowState, amount: int) -> bool:
        return amount == 0
