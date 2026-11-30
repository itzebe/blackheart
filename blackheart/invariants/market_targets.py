"""Executable targets for three more universal attack classes.

Each ships a **vulnerable** variant (a real, attacker-reachable invariant
violation) and a **guarded** variant that restores exactly one control. All are
engine fixtures -- deterministic, no I/O, no network, no real funds.

  * ``amm-first-depositor-donation`` -- the first LP mints one wei of shares and
    donates to the pool, so a later depositor's shares round to zero and the
    attacker withdraws the victim's deposit. Distinct from ``amm`` (swap output):
    this is *share issuance*.
  * ``unchecked-mul-overflow`` -- a fee computed in an ``unchecked`` block
    overflows on a large amount, so the fee wraps to zero and the swap pays no
    fee. Distinct from ``unchecked-underflow`` (a subtraction): this is
    *multiplication*.
  * ``ecrecover-zero-signer`` -- a signature check compares ``ecrecover``'s
    result to an owner that was never initialised, so an invalid signature that
    recovers to the zero address passes. Distinct from ``tx-origin-auth`` (the
    wrong subject) and ``access-control`` (no gate): this is *signature
    verification*.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


# --------------------------------------------------------------------------- #
# 1. AMM first-depositor donation -- a later depositor's shares round to zero
# --------------------------------------------------------------------------- #

@dataclass
class FirstDepositorState:
    total_shares: int = 0
    reserve: int = 0
    attacker_shares: int = 0
    attacker_in: int = 0
    attacker_out: int = 0
    victim_shares: int = 0
    victim_in: int = 0


class AmmFirstDepositorDonation(PureState, Target):
    """A pool whose first depositor inflates the share price with a donation."""

    name = "amm-first-depositor-donation"
    ACTORS = ["attacker", "victim"]
    DONATION = 10**6
    VICTIM_DEPOSIT = 1000

    def reset(self) -> FirstDepositorState:
        return FirstDepositorState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("deposit_first", ["attacker"], {}, weight=5,
                   description="mint the first share with 1 wei"),
            OpSpec("donate", ["attacker"], {}, weight=5,
                   description="donate to the pool without minting shares"),
            OpSpec("victim_deposit", ["victim"], {}, weight=5,
                   description="a victim deposits into the pool"),
            OpSpec("withdraw", ["attacker"], {}, weight=5,
                   description="burn the attacker's shares for reserve"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _shares_for(self, st: FirstDepositorState, amount: int) -> int:
        """Vulnerable: a huge reserve rounds a later depositor's shares to zero."""
        if st.total_shares == 0:
            return amount
        return amount * st.total_shares // st.reserve

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "attacker-cannot-extract-victim-deposit",
                "the attacker never withdraws more than they put in",
                lambda st: st.attacker_out <= st.attacker_in,
                severity_if_broken="critical",
            ),
        ]

    def step(self, st: FirstDepositorState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op == "deposit_first":
            shares = self._shares_for(st, 1)
            st.total_shares += shares
            st.reserve += 1
            st.attacker_shares += shares
            st.attacker_in += 1
            return
        if op == "donate":
            st.reserve += self.DONATION
            st.attacker_in += self.DONATION
            return
        if op == "victim_deposit":
            shares = self._shares_for(st, self.VICTIM_DEPOSIT)
            st.total_shares += shares
            st.reserve += self.VICTIM_DEPOSIT
            st.victim_shares += shares
            st.victim_in += self.VICTIM_DEPOSIT
            return
        if op != "withdraw" or st.attacker_shares <= 0 or st.total_shares <= 0:
            return
        out = st.reserve * st.attacker_shares // st.total_shares
        st.reserve -= out
        st.total_shares -= st.attacker_shares
        st.attacker_out += out
        st.attacker_shares = 0

    def snapshot(self, st: FirstDepositorState) -> dict[str, Any]:
        return {
            "total_shares": st.total_shares,
            "reserve": st.reserve,
            "attacker_shares": st.attacker_shares,
            "attacker_in": st.attacker_in,
            "attacker_out": st.attacker_out,
            "victim_shares": st.victim_shares,
            "victim_in": st.victim_in,
        }


class GuardedAmmFirstDepositorDonation(AmmFirstDepositorDonation):
    """Same pool, but every depositor receives at least one share."""

    name = "amm-first-depositor-donation-guarded"

    def _shares_for(self, st: FirstDepositorState, amount: int) -> int:
        if st.total_shares == 0:
            return amount
        return max(1, amount * st.total_shares // st.reserve)


# --------------------------------------------------------------------------- #
# 2. Unchecked multiplication overflow -- a fee wraps to zero
# --------------------------------------------------------------------------- #

@dataclass
class OverflowState:
    reserve: int = 2**256 - 1
    pool_fees: int = 0
    attacker_out: int = 0


class UncheckedMulOverflow(PureState, Target):
    """A fee computed in an unchecked block, so a large amount wraps it to zero."""

    name = "unchecked-mul-overflow"
    ACTORS = ["attacker"]
    FEE_BPS = 100
    BPS_DENOM = 10_000
    UINT256 = 2**256

    def reset(self) -> OverflowState:
        return OverflowState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("swap", self.ACTORS, {"amount": [1000, 2**255]}, weight=5,
                   description="swap through the fee-taking pool"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _fee(self, st: OverflowState, amount: int) -> int:
        """Vulnerable: unchecked multiplication wraps on a large amount."""
        return ((amount * self.FEE_BPS) % self.UINT256) // self.BPS_DENOM

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "fee-collected-covers-output",
                "the pool collects at least the true fee on the output",
                lambda st: st.pool_fees >= st.attacker_out * self.FEE_BPS // self.BPS_DENOM,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: OverflowState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "swap":
            return
        amount = int(params["amount"])
        fee = self._fee(st, amount)
        out = min(amount - fee, st.reserve)
        if out <= 0:
            return
        st.reserve -= out
        st.attacker_out += out
        st.pool_fees += fee

    def snapshot(self, st: OverflowState) -> dict[str, Any]:
        return {
            "reserve": st.reserve,
            "pool_fees": st.pool_fees,
            "attacker_out": st.attacker_out,
        }


class GuardedUncheckedMulOverflow(UncheckedMulOverflow):
    """Same pool, but the fee multiplication is checked."""

    name = "unchecked-mul-overflow-guarded"

    def _fee(self, st: OverflowState, amount: int) -> int:
        return amount * self.FEE_BPS // self.BPS_DENOM


# --------------------------------------------------------------------------- #
# 3. ecrecover zero signer -- an invalid signature recovers to the zero owner
# --------------------------------------------------------------------------- #

@dataclass
class SignerState:
    owner: str = "0x0"
    vault_balance: int = 1000
    attacker_balance: int = 0


class EcrecoverZeroSigner(PureState, Target):
    """A signature check that accepts ecrecover's zero-address failure value."""

    name = "ecrecover-zero-signer"
    ACTORS = ["attacker"]

    def reset(self) -> SignerState:
        return SignerState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("claim", self.ACTORS, {}, weight=5,
                   description="claim with a signature"),
        ]

    def _recovered(self, st: SignerState) -> str:
        """An invalid signature makes ecrecover return the zero address."""
        return "0x0"

    # -- the only difference between the vulnerable and guarded models -- #
    def _signer_ok(self, st: SignerState) -> bool:
        """Vulnerable: accepts the zero address, so any invalid signature passes."""
        return self._recovered(st) == st.owner

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "attacker-cannot-drain-vault",
                "an unprivileged caller never drains the vault",
                lambda st: st.attacker_balance == 0,
                severity_if_broken="critical",
            ),
        ]

    def step(self, st: SignerState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "claim" or not self._signer_ok(st):
            return
        amount = st.vault_balance
        st.vault_balance = 0
        st.attacker_balance += amount

    def snapshot(self, st: SignerState) -> dict[str, Any]:
        return {
            "owner": st.owner,
            "vault_balance": st.vault_balance,
            "attacker_balance": st.attacker_balance,
        }


class GuardedEcrecoverZeroSigner(EcrecoverZeroSigner):
    """Same check, but the zero address is rejected."""

    name = "ecrecover-zero-signer-guarded"

    def _signer_ok(self, st: SignerState) -> bool:
        recovered = self._recovered(st)
        return recovered != "0x0" and recovered == st.owner
