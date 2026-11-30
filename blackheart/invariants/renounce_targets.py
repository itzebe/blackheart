"""Executable targets for three more universal attack classes.

Each ships a **vulnerable** variant (a real, attacker-reachable invariant
violation) and a **guarded** variant that restores exactly one control. All are
engine fixtures -- deterministic, no I/O, no network, no real funds.

  * ``erc20-zero-burn`` -- a ``transfer`` to ``address(0)`` succeeds and burns the
    supply. Distinct from ``silent-transfer-failure`` (a bridge credit) and
    ``fee-on-transfer`` (an under-credit): this is the *zero address*.
  * ``self-liquidation`` -- a borrower liquidates its own *healthy* position for a
    bonus. Distinct from ``liquidation-overpay`` (a bonus on the debt) and the
    Hyperliquid threshold pair: this is the *self-liquidation*.
  * ``access-control-renounce`` -- an unguarded ``renounceOwnership`` sets the
    owner to ``address(0)``, leaving the contract ownerless. Distinct from the
    other access-control pairs (a missing guard on a privileged write): this is
    the *ownership loss*.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


# --------------------------------------------------------------------------- #
# 1. ERC20 zero burn -- a transfer to address(0) burns the supply
# --------------------------------------------------------------------------- #

@dataclass
class BurnState:
    attacker_balance: int = 1000
    total_supply: int = 1000


class ZeroBurn(PureState, Target):
    """A token whose transfer to address(0) burns the supply."""

    name = "erc20-zero-burn"
    ACTORS = ["attacker"]

    def reset(self) -> BurnState:
        return BurnState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("transfer", self.ACTORS, {}, weight=5,
                   description="transfer to address(0)"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _checks_zero_address(self, st: BurnState, to: str) -> bool:
        """Vulnerable: no zero-address check, so the transfer burns."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "supply-not-burned",
                "a transfer never silently burns supply",
                lambda st: st.total_supply == 1000,
                severity_if_broken="medium",
            ),
        ]

    def step(self, st: BurnState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "transfer":
            return
        to = "address(0)"
        if self._checks_zero_address(st, to):
            return
        st.attacker_balance -= 1000
        st.total_supply -= 1000

    def snapshot(self, st: BurnState) -> dict[str, Any]:
        return {
            "attacker_balance": st.attacker_balance,
            "total_supply": st.total_supply,
        }


class GuardedZeroBurn(ZeroBurn):
    """Same token, but a transfer to address(0) is refused."""

    name = "erc20-zero-burn-guarded"

    def _checks_zero_address(self, st: BurnState, to: str) -> bool:
        return to == "address(0)"


# --------------------------------------------------------------------------- #
# 2. Self-liquidation -- a borrower liquidates its own healthy position
# --------------------------------------------------------------------------- #

@dataclass
class SelfLiquidationState:
    collateral: int = 1000
    debt: int = 500
    attacker_gain: int = 0


class SelfLiquidation(PureState, Target):
    """A lending market that lets a borrower liquidate itself."""

    name = "self-liquidation"
    ACTORS = ["attacker"]

    def reset(self) -> SelfLiquidationState:
        return SelfLiquidationState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("liquidate", self.ACTORS, {}, weight=5,
                   description="liquidate own position"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _liquidatable(self, st: SelfLiquidationState) -> bool:
        """Vulnerable: any position with debt is liquidatable."""
        return st.debt > 0

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "no-bonus-on-healthy",
                "a healthy position is never liquidated for a bonus",
                lambda st: st.attacker_gain == 0,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: SelfLiquidationState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "liquidate" or not self._liquidatable(st):
            return
        bonus = st.collateral // 10
        st.attacker_gain += bonus
        st.collateral -= bonus

    def snapshot(self, st: SelfLiquidationState) -> dict[str, Any]:
        return {
            "collateral": st.collateral,
            "debt": st.debt,
            "attacker_gain": st.attacker_gain,
        }


class GuardedSelfLiquidation(SelfLiquidation):
    """Same market, but only an underwater position is liquidatable."""

    name = "self-liquidation-guarded"

    def _liquidatable(self, st: SelfLiquidationState) -> bool:
        return st.debt * 2 > st.collateral


# --------------------------------------------------------------------------- #
# 3. Access-control renounce -- an unguarded renounceOwnership
# --------------------------------------------------------------------------- #

@dataclass
class RenounceState:
    owner: str = "owner"
    renounced: bool = False


class RenounceOwnership(PureState, Target):
    """A contract whose renounceOwnership has no access check."""

    name = "access-control-renounce"
    ACTORS = ["attacker"]

    def reset(self) -> RenounceState:
        return RenounceState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("renounce", self.ACTORS, {}, weight=5,
                   description="renounce ownership"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _may_renounce(self, st: RenounceState, actor: str) -> bool:
        """Vulnerable: any caller may renounce ownership."""
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "owner-never-zero",
                "the contract always has an owner",
                lambda st: st.owner != "address(0)",
                severity_if_broken="high",
            ),
        ]

    def step(self, st: RenounceState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "renounce" or not self._may_renounce(st, actor):
            return
        st.owner = "address(0)"
        st.renounced = True

    def snapshot(self, st: RenounceState) -> dict[str, Any]:
        return {"owner": st.owner, "renounced": st.renounced}


class GuardedRenounceOwnership(RenounceOwnership):
    """Same contract, but only the owner may renounce."""

    name = "access-control-renounce-guarded"

    def _may_renounce(self, st: RenounceState, actor: str) -> bool:
        return actor == "owner"
