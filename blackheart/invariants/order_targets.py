"""Executable targets for three more universal attack classes.

Each ships a **vulnerable** variant (a real, attacker-reachable invariant
violation) and a **guarded** variant that restores exactly one control. All are
engine fixtures -- deterministic, no I/O, no network, no real funds.

  * ``rounding-fee-ceil`` -- a fee floors instead of ceiling, so a dust transfer
    pays zero and the protocol loses the rounding remainder. Distinct from
    ``rounding-precision`` (share issuance): this is *fee direction*.
  * ``settlement-refund-replay`` -- a refund credits the escrow without an
    idempotency check, so it can be called twice. Distinct from
    ``cross-chain-deposit`` / ``egress-retry`` (settlement paths): this is
    *refund replay*.
  * ``approve-race`` -- an allowance reduction can be front-run: the spender
    spends the old allowance first, then spends the reduced one. Distinct from
    ``timing-expiry`` (a deadline) and ``timing-cliff`` (a start): this is
    *front-running an approval change*.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


# --------------------------------------------------------------------------- #
# 1. Rounding fee -- a fee that floors to zero on a dust transfer
# --------------------------------------------------------------------------- #

@dataclass
class FeeState:
    fees: int = 0
    transferred: int = 0
    transfers: int = 0


class RoundedDownFee(PureState, Target):
    """A fee that floors, so a dust transfer pays nothing."""

    name = "rounding-fee-ceil"
    ACTORS = ["attacker"]
    FEE_BPS = 100
    BPS_DENOM = 10_000

    def reset(self) -> FeeState:
        return FeeState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("transfer", self.ACTORS, {"amount": [1, 99]}, weight=5,
                   description="transfer an amount and pay the fee"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _fee(self, st: FeeState, amount: int) -> int:
        """Vulnerable: floors, so a dust fee is zero."""
        return amount * self.FEE_BPS // self.BPS_DENOM

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "fee-covers-ceiling",
                "the fee collected is at least the ceiling of the true fee",
                lambda st: st.fees >= (st.transferred * self.FEE_BPS + self.BPS_DENOM - 1) // self.BPS_DENOM,
                severity_if_broken="medium",
            ),
        ]

    def step(self, st: FeeState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "transfer":
            return
        amount = int(params["amount"])
        st.fees += self._fee(st, amount)
        st.transferred += amount
        st.transfers += 1

    def snapshot(self, st: FeeState) -> dict[str, Any]:
        return {
            "fees": st.fees,
            "transferred": st.transferred,
            "transfers": st.transfers,
        }


class GuardedRoundedDownFee(RoundedDownFee):
    """Same fee, but it rounds up so the protocol never loses the remainder."""

    name = "rounding-fee-ceil-guarded"

    def _fee(self, st: FeeState, amount: int) -> int:
        return (amount * self.FEE_BPS + self.BPS_DENOM - 1) // self.BPS_DENOM


# --------------------------------------------------------------------------- #
# 2. Settlement refund replay -- a refund with no idempotency check
# --------------------------------------------------------------------------- #

@dataclass
class RefundState:
    escrow: int = 1000
    user_balance: int = 0
    refunds: int = 0


class RefundReplay(PureState, Target):
    """A refund that credits the escrow without marking it refunded."""

    name = "settlement-refund-replay"
    ACTORS = ["attacker"]

    def reset(self) -> RefundState:
        return RefundState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("refund", self.ACTORS, {}, weight=5,
                   description="refund the escrowed amount"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _may_refund(self, st: RefundState) -> bool:
        """Vulnerable: no idempotency check, so the refund can replay."""
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "refund-not-exceeded",
                "the total refund never exceeds the escrow",
                lambda st: st.user_balance <= 1000,
                severity_if_broken="critical",
            ),
        ]

    def step(self, st: RefundState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "refund" or not self._may_refund(st):
            return
        st.user_balance += st.escrow
        st.refunds += 1

    def snapshot(self, st: RefundState) -> dict[str, Any]:
        return {
            "escrow": st.escrow,
            "user_balance": st.user_balance,
            "refunds": st.refunds,
        }


class GuardedRefundReplay(RefundReplay):
    """Same refund, but it can only be paid once."""

    name = "settlement-refund-replay-guarded"

    def _may_refund(self, st: RefundState) -> bool:
        return st.refunds == 0


# --------------------------------------------------------------------------- #
# 3. Approve race -- a spender front-runs an allowance reduction
# --------------------------------------------------------------------------- #

@dataclass
class ApproveState:
    allowance: int = 100
    spent: int = 0
    reduced: bool = False


class ApproveRace(PureState, Target):
    """A spender that spends the old allowance, then the reduced one."""

    name = "approve-race"
    ACTORS = ["attacker", "owner"]
    INITIAL = 100
    REDUCED = 50

    def reset(self) -> ApproveState:
        return ApproveState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("spend", ["attacker"], {}, weight=5,
                   description="spend the full allowance"),
            OpSpec("reduce", ["owner"], {}, weight=5,
                   description="reduce the allowance"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _may_reduce(self, st: ApproveState) -> bool:
        """Vulnerable: reduces even after the spender has spent."""
        return not st.reduced

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "spent-within-approval",
                "the spender never spends more than the largest approval",
                lambda st: st.spent <= self.INITIAL,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: ApproveState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op == "spend":
            amount = st.allowance
            st.spent += amount
            st.allowance = 0
            return
        if op != "reduce" or not self._may_reduce(st):
            return
        st.allowance = self.REDUCED
        st.reduced = True

    def snapshot(self, st: ApproveState) -> dict[str, Any]:
        return {
            "allowance": st.allowance,
            "spent": st.spent,
            "reduced": st.reduced,
        }


class GuardedApproveRace(ApproveRace):
    """Same approval, but it cannot be reduced after the spender has spent."""

    name = "approve-race-guarded"

    def _may_reduce(self, st: ApproveState) -> bool:
        return not st.reduced and st.spent == 0
