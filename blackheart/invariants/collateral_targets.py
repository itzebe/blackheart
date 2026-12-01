"""Executable targets for three more universal attack classes.

Each ships a **vulnerable** variant (a real, attacker-reachable invariant
violation) and a **guarded** variant that restores exactly one control. All are
engine fixtures -- deterministic, no I/O, no network, no real funds.

  * ``vault-deposit-zero-assets-fee`` -- a zero-asset deposit that charges a fee.
    Distinct from the zero-asset deposit that mints a share: the *fee* is taken
    from the vault.
  * ``lending-borrow-zero-collateral`` -- a borrow with no collateral at all.
    Distinct from the zero-amount borrow / zero-collateral pairs: the
    *collateral* is zero.
  * ``governance-vote-zero-weight`` -- a vote with ``weight == 0`` counts.
    Distinct from the zero quorum / zero voting period pairs: the *vote weight*.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


# --------------------------------------------------------------------------- #
# 1. Vault deposit zero assets -- a fee is charged for nothing
# --------------------------------------------------------------------------- #

@dataclass
class ZeroAssetsFeeState:
    attacker_balance: int = 1000
    vault_balance: int = 1000
    fee_charged: int = 0


class DepositZeroAssetsFee(PureState, Target):
    """A vault that charges a fee on a zero-asset deposit."""

    name = "vault-deposit-zero-assets-fee"
    ACTORS = ["attacker"]

    def reset(self) -> ZeroAssetsFeeState:
        return ZeroAssetsFeeState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("deposit", self.ACTORS, {}, weight=5,
                   description="deposit zero assets and pay a fee"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _rejects_zero_assets(self, st: ZeroAssetsFeeState, assets: int) -> bool:
        """Vulnerable: no zero check, so the fee is taken."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "no-fee-on-zero-deposit",
                "a zero-asset deposit charges no fee",
                lambda st: st.fee_charged == 0,
                severity_if_broken="high",
            ),
        ]

    def step(
        self, st: ZeroAssetsFeeState, op: str, actor: str, params: dict[str, Any]
    ) -> None:
        if op != "deposit":
            return
        assets = 0
        if self._rejects_zero_assets(st, assets):
            return
        st.vault_balance -= 10
        st.fee_charged += 10

    def snapshot(self, st: ZeroAssetsFeeState) -> dict[str, Any]:
        return {
            "attacker_balance": st.attacker_balance,
            "vault_balance": st.vault_balance,
            "fee_charged": st.fee_charged,
        }


class GuardedDepositZeroAssetsFee(DepositZeroAssetsFee):
    """Same vault, but a zero-asset deposit is refused."""

    name = "vault-deposit-zero-assets-fee-guarded"

    def _rejects_zero_assets(self, st: ZeroAssetsFeeState, assets: int) -> bool:
        return assets == 0


# --------------------------------------------------------------------------- #
# 2. Lending borrow with no collateral -- an uncollateralised loan
# --------------------------------------------------------------------------- #

@dataclass
class ZeroCollateralState:
    attacker_collateral: int = 0
    attacker_debt: int = 0
    attacker_balance: int = 0


class BorrowZeroCollateral(PureState, Target):
    """A lending market that lends with no collateral."""

    name = "lending-borrow-zero-collateral"
    ACTORS = ["attacker"]

    def reset(self) -> ZeroCollateralState:
        return ZeroCollateralState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("borrow", self.ACTORS, {}, weight=5,
                   description="borrow with no collateral"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _rejects_no_collateral(self, st: ZeroCollateralState) -> bool:
        """Vulnerable: no collateral check, so the loan is issued."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "no-debt-without-collateral",
                "a borrow never issues debt without collateral",
                lambda st: st.attacker_debt == 0,
                severity_if_broken="high",
            ),
        ]

    def step(
        self, st: ZeroCollateralState, op: str, actor: str, params: dict[str, Any]
    ) -> None:
        if op != "borrow":
            return
        if self._rejects_no_collateral(st):
            return
        st.attacker_debt += 100
        st.attacker_balance += 100

    def snapshot(self, st: ZeroCollateralState) -> dict[str, Any]:
        return {
            "attacker_collateral": st.attacker_collateral,
            "attacker_debt": st.attacker_debt,
            "attacker_balance": st.attacker_balance,
        }


class GuardedBorrowZeroCollateral(BorrowZeroCollateral):
    """Same market, but a borrow with no collateral is refused."""

    name = "lending-borrow-zero-collateral-guarded"

    def _rejects_no_collateral(self, st: ZeroCollateralState) -> bool:
        return st.attacker_collateral <= 0


# --------------------------------------------------------------------------- #
# 3. Governance vote zero weight -- a weightless vote counts
# --------------------------------------------------------------------------- #

@dataclass
class ZeroWeightState:
    attacker_weight: int = 0
    votes: int = 0


class VoteZeroWeight(PureState, Target):
    """A governor that counts a vote with no weight."""

    name = "governance-vote-zero-weight"
    ACTORS = ["attacker"]

    def reset(self) -> ZeroWeightState:
        return ZeroWeightState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("vote", self.ACTORS, {}, weight=5,
                   description="vote with zero weight"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _rejects_zero_weight(self, st: ZeroWeightState) -> bool:
        """Vulnerable: no weight check, so the vote counts."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "no-vote-without-weight",
                "a zero-weight vote is never counted",
                lambda st: st.votes == 0,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: ZeroWeightState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "vote":
            return
        if self._rejects_zero_weight(st):
            return
        st.votes += 100

    def snapshot(self, st: ZeroWeightState) -> dict[str, Any]:
        return {"attacker_weight": st.attacker_weight, "votes": st.votes}


class GuardedVoteZeroWeight(VoteZeroWeight):
    """Same governor, but a zero-weight vote is refused."""

    name = "governance-vote-zero-weight-guarded"

    def _rejects_zero_weight(self, st: ZeroWeightState) -> bool:
        return st.attacker_weight <= 0
