"""Executable targets for three more universal attack classes.

Each ships a **vulnerable** variant (a real, attacker-reachable invariant
violation) and a **guarded** variant that restores exactly one control. All are
engine fixtures -- deterministic, no I/O, no network, no real funds.

  * ``threshold-non-owner`` -- a multisig counts a signature from an address that
    is not an owner, so a non-owner completes the quorum. Distinct from
    ``threshold-signing`` (one repeated share): this is *signer identity*.
  * ``portfolio-margin-double-collateral`` -- a deposit credits collateral
    without debiting the source, so the same tokens are counted twice and the
    account borrows more than it posted. Distinct from ``hl-pm-supply``
    (supply accounting): this is *double-counted collateral*.
  * ``erc721-callback-reentrancy`` -- a redeem pays before burning the NFT, so
    ``safeTransferFrom``'s ``onERC721Received`` re-enters and pays again.
    Distinct from ``callback-reentrancy`` (an ERC20 hook): this is the
    *ERC721 receiver*.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


# --------------------------------------------------------------------------- #
# 1. Threshold -- a signature from a non-owner counts toward the quorum
# --------------------------------------------------------------------------- #

@dataclass
class ThresholdState:
    owners: tuple = ("a", "b", "c")
    threshold: int = 2
    signers: tuple = ("attacker", "a")
    executed: bool = False
    attacker_gain: int = 0


class NonOwnerSignature(PureState, Target):
    """A multisig that counts any signer, not only the owners."""

    name = "threshold-non-owner"
    ACTORS = ["attacker"]

    def reset(self) -> ThresholdState:
        return ThresholdState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("execute", self.ACTORS, {}, weight=5,
                   description="execute with a signature set"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _quorum_ok(self, st: ThresholdState) -> bool:
        """Vulnerable: counts every signer, including non-owners."""
        return len(st.signers) >= st.threshold

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "non-owner-cannot-authorise",
                "a signature from a non-owner never authorises",
                lambda st: st.attacker_gain == 0,
                severity_if_broken="critical",
            ),
        ]

    def step(self, st: ThresholdState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "execute" or st.executed or not self._quorum_ok(st):
            return
        st.executed = True
        st.attacker_gain += 100

    def snapshot(self, st: ThresholdState) -> dict[str, Any]:
        return {
            "owners": list(st.owners),
            "threshold": st.threshold,
            "signers": list(st.signers),
            "executed": st.executed,
            "attacker_gain": st.attacker_gain,
        }


class GuardedNonOwnerSignature(NonOwnerSignature):
    """Same quorum, but only owner signatures count."""

    name = "threshold-non-owner-guarded"

    def _quorum_ok(self, st: ThresholdState) -> bool:
        return len(set(st.signers) & set(st.owners)) >= st.threshold


# --------------------------------------------------------------------------- #
# 2. Portfolio margin -- the same collateral counted twice
# --------------------------------------------------------------------------- #

@dataclass
class MarginState:
    attacker_tokens: int = 100
    collateral: int = 0
    borrowed: int = 0
    deposits: int = 0


class DoubleCollateral(PureState, Target):
    """A deposit that credits collateral without debiting the source."""

    name = "portfolio-margin-double-collateral"
    ACTORS = ["attacker"]
    DEPOSIT = 100

    def reset(self) -> MarginState:
        return MarginState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("deposit", self.ACTORS, {}, weight=5,
                   description="post collateral"),
            OpSpec("borrow", self.ACTORS, {}, weight=5,
                   description="borrow against collateral"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _debits_source(self, st: MarginState) -> bool:
        """Vulnerable: the deposit does not debit the source balance."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "borrow-within-deposit",
                "the borrower never borrows more than they posted",
                lambda st: st.borrowed <= 100,
                severity_if_broken="critical",
            ),
        ]

    def step(self, st: MarginState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op == "deposit":
            if self._debits_source(st) and st.attacker_tokens < self.DEPOSIT:
                return
            st.collateral += self.DEPOSIT
            if self._debits_source(st):
                st.attacker_tokens -= self.DEPOSIT
            st.deposits += 1
            return
        if op != "borrow":
            return
        amount = st.collateral
        st.borrowed += amount
        st.collateral = 0

    def snapshot(self, st: MarginState) -> dict[str, Any]:
        return {
            "attacker_tokens": st.attacker_tokens,
            "collateral": st.collateral,
            "borrowed": st.borrowed,
            "deposits": st.deposits,
        }


class GuardedDoubleCollateral(DoubleCollateral):
    """Same deposit, but it debits the source so it can only be posted once."""

    name = "portfolio-margin-double-collateral-guarded"

    def _debits_source(self, st: MarginState) -> bool:
        return True


# --------------------------------------------------------------------------- #
# 3. ERC721 callback reentrancy -- pays before burning the NFT
# --------------------------------------------------------------------------- #

@dataclass
class NftState:
    vault_nfts: int = 1
    vault_balance: int = 1000
    attacker_balance: int = 0


class ERC721CallbackReentrancy(PureState, Target):
    """A redeem that pays before burning the NFT, so the receiver re-enters."""

    name = "erc721-callback-reentrancy"
    ACTORS = ["attacker"]

    def reset(self) -> NftState:
        return NftState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("redeem", self.ACTORS, {}, weight=5,
                   description="redeem an NFT for the vault balance"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _burns_before_pay(self, st: NftState) -> bool:
        """Vulnerable: pays first, so the callback re-enters while the NFT is unburned."""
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

    def step(self, st: NftState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "redeem" or st.vault_nfts <= 0:
            return
        if self._burns_before_pay(st):
            st.vault_nfts -= 1
            st.attacker_balance += st.vault_balance
            st.vault_balance = 0
            return
        # Vulnerable: pay, the onERC721Received callback re-enters and pays again,
        # then the outer call burns the NFT once.
        st.attacker_balance += st.vault_balance
        st.attacker_balance += st.vault_balance
        st.vault_nfts -= 1
        st.vault_balance = 0

    def snapshot(self, st: NftState) -> dict[str, Any]:
        return {
            "vault_nfts": st.vault_nfts,
            "vault_balance": st.vault_balance,
            "attacker_balance": st.attacker_balance,
        }


class GuardedERC721CallbackReentrancy(ERC721CallbackReentrancy):
    """Same redeem, but it burns the NFT before paying."""

    name = "erc721-callback-reentrancy-guarded"

    def _burns_before_pay(self, st: NftState) -> bool:
        return True
