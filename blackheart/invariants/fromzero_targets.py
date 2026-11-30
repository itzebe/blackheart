"""Executable targets for three more universal attack classes.

Each ships a **vulnerable** variant (a real, attacker-reachable invariant
violation) and a **guarded** variant that restores exactly one control. All are
engine fixtures -- deterministic, no I/O, no network, no real funds.

  * ``erc20-transfer-from-zero`` -- a ``transferFrom`` from ``address(0)`` mints.
    Distinct from the zero-address burn / self transfer pairs: the *source* is
    the zero address.
  * ``staking-unstake-zero`` -- an unstake of ``amount == 0`` pays out. Distinct
    from the unstake-without-stake / claim-without-stake pairs: the *zero
    amount*.
  * ``vault-deposit-self-receiver`` -- a deposit to ``address(this)`` parks the
    shares in the vault. Distinct from the zero-receiver deposit: the *vault
    itself*.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


# --------------------------------------------------------------------------- #
# 1. ERC20 transferFrom from address(0) -- mints out of thin air
# --------------------------------------------------------------------------- #

@dataclass
class FromZeroState:
    attacker_balance: int = 0
    total_supply: int = 1000


class TransferFromZero(PureState, Target):
    """A token whose transferFrom from address(0) mints."""

    name = "erc20-transfer-from-zero"
    ACTORS = ["attacker"]

    def reset(self) -> FromZeroState:
        return FromZeroState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("transfer_from", self.ACTORS, {}, weight=5,
                   description="transferFrom from address(0)"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _rejects_zero_from(self, st: FromZeroState, from_: str) -> bool:
        """Vulnerable: no check, so the transferFrom mints."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "no-mint-from-zero",
                "a transferFrom never mints from address(0)",
                lambda st: st.total_supply == 1000,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: FromZeroState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "transfer_from":
            return
        from_ = "address(0)"
        if self._rejects_zero_from(st, from_):
            return
        st.attacker_balance += 100
        st.total_supply += 100

    def snapshot(self, st: FromZeroState) -> dict[str, Any]:
        return {
            "attacker_balance": st.attacker_balance,
            "total_supply": st.total_supply,
        }


class GuardedTransferFromZero(TransferFromZero):
    """Same token, but a transferFrom from address(0) is refused."""

    name = "erc20-transfer-from-zero-guarded"

    def _rejects_zero_from(self, st: FromZeroState, from_: str) -> bool:
        return from_ == "address(0)"


# --------------------------------------------------------------------------- #
# 2. Staking unstake zero -- a zero-amount unstake pays out
# --------------------------------------------------------------------------- #

@dataclass
class UnstakeZeroState:
    attacker_staked: int = 0
    attacker_balance: int = 0
    pool_balance: int = 1000


class UnstakeZero(PureState, Target):
    """A staking pool that pays out for a zero-amount unstake."""

    name = "staking-unstake-zero"
    ACTORS = ["attacker"]

    def reset(self) -> UnstakeZeroState:
        return UnstakeZeroState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("unstake", self.ACTORS, {}, weight=5, description="unstake zero"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _rejects_zero(self, st: UnstakeZeroState, amount: int) -> bool:
        """Vulnerable: no zero check, so the unstake pays out."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "zero-unstake-pays-nothing",
                "a zero unstake pays nothing",
                lambda st: st.attacker_balance == 0,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: UnstakeZeroState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "unstake":
            return
        amount = 0
        if self._rejects_zero(st, amount):
            return
        st.attacker_balance += 100
        st.pool_balance -= 100

    def snapshot(self, st: UnstakeZeroState) -> dict[str, Any]:
        return {
            "attacker_staked": st.attacker_staked,
            "attacker_balance": st.attacker_balance,
            "pool_balance": st.pool_balance,
        }


class GuardedUnstakeZero(UnstakeZero):
    """Same pool, but a zero unstake is refused."""

    name = "staking-unstake-zero-guarded"

    def _rejects_zero(self, st: UnstakeZeroState, amount: int) -> bool:
        return amount == 0


# --------------------------------------------------------------------------- #
# 3. Vault deposit to address(this) -- shares parked in the vault
# --------------------------------------------------------------------------- #

@dataclass
class SelfReceiverState:
    attacker_balance: int = 1000
    vault_shares: int = 0
    total_shares: int = 1000


class DepositSelfReceiver(PureState, Target):
    """A vault that mints shares to address(this)."""

    name = "vault-deposit-self-receiver"
    ACTORS = ["attacker"]

    def reset(self) -> SelfReceiverState:
        return SelfReceiverState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("deposit", self.ACTORS, {}, weight=5,
                   description="deposit to address(this)"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _rejects_self_receiver(self, st: SelfReceiverState, receiver: str) -> bool:
        """Vulnerable: no check, so the shares are parked in the vault."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "no-shares-in-vault",
                "a deposit never mints shares to the vault itself",
                lambda st: st.vault_shares == 0,
                severity_if_broken="high",
            ),
        ]

    def step(
        self, st: SelfReceiverState, op: str, actor: str, params: dict[str, Any]
    ) -> None:
        if op != "deposit":
            return
        receiver = "address(this)"
        if self._rejects_self_receiver(st, receiver):
            return
        st.attacker_balance -= 100
        st.vault_shares += 100
        st.total_shares += 100

    def snapshot(self, st: SelfReceiverState) -> dict[str, Any]:
        return {
            "attacker_balance": st.attacker_balance,
            "vault_shares": st.vault_shares,
            "total_shares": st.total_shares,
        }


class GuardedDepositSelfReceiver(DepositSelfReceiver):
    """Same vault, but a deposit to address(this) is refused."""

    name = "vault-deposit-self-receiver-guarded"

    def _rejects_self_receiver(self, st: SelfReceiverState, receiver: str) -> bool:
        return receiver == "address(this)"
