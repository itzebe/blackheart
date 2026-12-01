"""Executable targets for three more universal attack classes.

Each ships a **vulnerable** variant (a real, attacker-reachable invariant
violation) and a **guarded** variant that restores exactly one control. All are
engine fixtures -- deterministic, no I/O, no network, no real funds.

  * ``lending-liquidate-zero-seize`` -- a liquidation that seizes nothing but
    still reduces the debt. Distinct from the zero-debt / overpay pairs: the
    *seize amount*.
  * ``oracle-answer-negative`` -- a negative answer on a complete round.
    Distinct from the zero-price / stale-round pairs: the *sign* of the answer.
  * ``vault-withdraw-zero-owner`` -- a withdraw where ``owner == address(0)``.
    Distinct from the zero-shares / zero-receiver withdraws: the *owner*.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


# --------------------------------------------------------------------------- #
# 1. Lending liquidate zero seize -- the debt drops but nothing is seized
# --------------------------------------------------------------------------- #

@dataclass
class ZeroSeizeState:
    attacker_collateral: int = 1000
    attacker_debt: int = 1000
    seized: int = 0


class LiquidateZeroSeize(PureState, Target):
    """A liquidation that reduces debt without seizing collateral."""

    name = "lending-liquidate-zero-seize"
    ACTORS = ["attacker"]

    def reset(self) -> ZeroSeizeState:
        return ZeroSeizeState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("liquidate", self.ACTORS, {}, weight=5,
                   description="liquidate and seize zero collateral"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _rejects_zero_seize(self, st: ZeroSeizeState, seize: int) -> bool:
        """Vulnerable: no seize check, so the debt drops for nothing."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "no-debt-drop-without-seize",
                "a liquidation never reduces debt without seizing collateral",
                lambda st: st.attacker_debt == 1000,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: ZeroSeizeState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "liquidate":
            return
        seize = 0
        if self._rejects_zero_seize(st, seize):
            return
        st.attacker_collateral -= seize
        st.attacker_debt -= 100
        st.seized += seize

    def snapshot(self, st: ZeroSeizeState) -> dict[str, Any]:
        return {
            "attacker_collateral": st.attacker_collateral,
            "attacker_debt": st.attacker_debt,
            "seized": st.seized,
        }


class GuardedLiquidateZeroSeize(LiquidateZeroSeize):
    """Same liquidation, but a zero seize is refused."""

    name = "lending-liquidate-zero-seize-guarded"

    def _rejects_zero_seize(self, st: ZeroSeizeState, seize: int) -> bool:
        return seize <= 0


# --------------------------------------------------------------------------- #
# 2. Oracle answer negative -- a negative price on a complete round
# --------------------------------------------------------------------------- #

@dataclass
class NegativeAnswerState:
    price: int = 1000
    updated: bool = False


class OracleAnswerNegative(PureState, Target):
    """An oracle that accepts a negative answer."""

    name = "oracle-answer-negative"
    ACTORS = ["attacker"]

    def reset(self) -> NegativeAnswerState:
        return NegativeAnswerState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("submit", self.ACTORS, {}, weight=5,
                   description="submit a negative answer"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _rejects_negative(self, st: NegativeAnswerState, answer: int) -> bool:
        """Vulnerable: no sign check, so the negative price is stored."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "price-never-negative",
                "a complete round never stores a negative answer",
                lambda st: st.price > 0,
                severity_if_broken="high",
            ),
        ]

    def step(
        self, st: NegativeAnswerState, op: str, actor: str, params: dict[str, Any]
    ) -> None:
        if op != "submit":
            return
        answer = -1
        if self._rejects_negative(st, answer):
            return
        st.price = answer
        st.updated = True

    def snapshot(self, st: NegativeAnswerState) -> dict[str, Any]:
        return {"price": st.price, "updated": st.updated}


class GuardedOracleAnswerNegative(OracleAnswerNegative):
    """Same oracle, but a negative answer is refused."""

    name = "oracle-answer-negative-guarded"

    def _rejects_negative(self, st: NegativeAnswerState, answer: int) -> bool:
        return answer <= 0


# --------------------------------------------------------------------------- #
# 3. Vault withdraw with no owner -- shares burned for address(0)
# --------------------------------------------------------------------------- #

@dataclass
class ZeroOwnerState:
    attacker_shares: int = 1000
    burned_shares: int = 0


class WithdrawZeroOwner(PureState, Target):
    """A vault that burns shares for a withdraw by address(0)."""

    name = "vault-withdraw-zero-owner"
    ACTORS = ["attacker"]

    def reset(self) -> ZeroOwnerState:
        return ZeroOwnerState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("withdraw", self.ACTORS, {}, weight=5,
                   description="withdraw with owner == address(0)"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _rejects_zero_owner(self, st: ZeroOwnerState, owner: str) -> bool:
        """Vulnerable: no owner check, so the shares are burned."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "no-burn-on-withdraw",
                "a withdraw never burns shares for address(0)",
                lambda st: st.burned_shares == 0,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: ZeroOwnerState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "withdraw":
            return
        owner = "address(0)"
        if self._rejects_zero_owner(st, owner):
            return
        st.attacker_shares -= 100
        st.burned_shares += 100

    def snapshot(self, st: ZeroOwnerState) -> dict[str, Any]:
        return {
            "attacker_shares": st.attacker_shares,
            "burned_shares": st.burned_shares,
        }


class GuardedWithdrawZeroOwner(WithdrawZeroOwner):
    """Same vault, but a withdraw by address(0) is refused."""

    name = "vault-withdraw-zero-owner-guarded"

    def _rejects_zero_owner(self, st: ZeroOwnerState, owner: str) -> bool:
        return owner == "address(0)"
