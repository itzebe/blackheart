"""Executable targets for three more universal attack classes.

Each ships a **vulnerable** variant (a real, attacker-reachable invariant
violation) and a **guarded** variant that restores exactly one control. All are
engine fixtures -- deterministic, no I/O, no network, no real funds.

  * ``vault-deposit-arbitrary-receiver`` -- a deposit that spends a third party's
    assets (payer != receiver, no allowance). Distinct from the zero-receiver
    pair: the *payer* is the victim.
  * ``lending-liquidate-zero-debt`` -- a liquidation of ``debt == 0`` seizes
    collateral. Distinct from the overpay / self-liquidation pairs: the *zero
    debt*.
  * ``oracle-round-regression`` -- a consumer that accepts an *older* round
    (``roundId`` decreases). Distinct from staleness / incomplete-round /
    round-zero: the *regression*.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


# --------------------------------------------------------------------------- #
# 1. Vault deposit with an arbitrary payer -- spends a third party's assets
# --------------------------------------------------------------------------- #

@dataclass
class ArbitraryReceiverState:
    victim_balance: int = 1000
    attacker_shares: int = 0
    attacker_balance: int = 0


class DepositArbitraryReceiver(PureState, Target):
    """A vault that lets a deposit spend a third party's assets."""

    name = "vault-deposit-arbitrary-receiver"
    ACTORS = ["attacker"]

    def reset(self) -> ArbitraryReceiverState:
        return ArbitraryReceiverState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("deposit", self.ACTORS, {}, weight=5,
                   description="deposit with an arbitrary payer"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _rejects_third_party(
        self, st: ArbitraryReceiverState, payer: str, receiver: str, allowance: int
    ) -> bool:
        """Vulnerable: no allowance check, so a third party's assets are spent."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "payer-consented",
                "a deposit never spends a third party's assets",
                lambda st: st.attacker_shares == 0,
                severity_if_broken="high",
            ),
        ]

    def step(
        self, st: ArbitraryReceiverState, op: str, actor: str, params: dict[str, Any]
    ) -> None:
        if op != "deposit":
            return
        payer, receiver, allowance = "victim", "attacker", 0
        if self._rejects_third_party(st, payer, receiver, allowance):
            return
        st.victim_balance -= 100
        st.attacker_shares += 100

    def snapshot(self, st: ArbitraryReceiverState) -> dict[str, Any]:
        return {
            "victim_balance": st.victim_balance,
            "attacker_shares": st.attacker_shares,
            "attacker_balance": st.attacker_balance,
        }


class GuardedDepositArbitraryReceiver(DepositArbitraryReceiver):
    """Same vault, but a third-party payer needs an allowance."""

    name = "vault-deposit-arbitrary-receiver-guarded"

    def _rejects_third_party(
        self, st: ArbitraryReceiverState, payer: str, receiver: str, allowance: int
    ) -> bool:
        return payer != receiver and allowance <= 0


# --------------------------------------------------------------------------- #
# 2. Lending liquidate zero debt -- seizes collateral for nothing
# --------------------------------------------------------------------------- #

@dataclass
class LiquidateState:
    victim_collateral: int = 1000
    attacker_gain: int = 0


class LiquidateZeroDebt(PureState, Target):
    """A lending market that seizes collateral for a zero debt."""

    name = "lending-liquidate-zero-debt"
    ACTORS = ["attacker"]

    def reset(self) -> LiquidateState:
        return LiquidateState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("liquidate", self.ACTORS, {}, weight=5,
                   description="liquidate zero debt"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _rejects_zero(self, st: LiquidateState, debt: int) -> bool:
        """Vulnerable: no zero check, so the collateral is seized."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "zero-debt-seizes-nothing",
                "a zero-debt liquidation seizes no collateral",
                lambda st: st.attacker_gain == 0,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: LiquidateState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "liquidate":
            return
        debt = 0
        if self._rejects_zero(st, debt):
            return
        st.victim_collateral -= 100
        st.attacker_gain += 100

    def snapshot(self, st: LiquidateState) -> dict[str, Any]:
        return {
            "victim_collateral": st.victim_collateral,
            "attacker_gain": st.attacker_gain,
        }


class GuardedLiquidateZeroDebt(LiquidateZeroDebt):
    """Same market, but a zero-debt liquidation is refused."""

    name = "lending-liquidate-zero-debt-guarded"

    def _rejects_zero(self, st: LiquidateState, debt: int) -> bool:
        return debt == 0


# --------------------------------------------------------------------------- #
# 3. Oracle round regression -- a consumer accepts an older round
# --------------------------------------------------------------------------- #

@dataclass
class RoundState:
    last_round: int = 100
    attacker_gain: int = 0


class RoundRegression(PureState, Target):
    """A consumer that accepts a round that regresses."""

    name = "oracle-round-regression"
    ACTORS = ["attacker"]

    def reset(self) -> RoundState:
        return RoundState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("consume", self.ACTORS, {}, weight=5,
                   description="consume an older round"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _rejects_regression(self, st: RoundState, round_id: int) -> bool:
        """Vulnerable: no regression check, so the old round is consumed."""
        return False

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "round-never-regresses",
                "a consumer never accepts an older round",
                lambda st: st.attacker_gain == 0,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: RoundState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "consume":
            return
        round_id = 50
        if self._rejects_regression(st, round_id):
            return
        st.attacker_gain = 100

    def snapshot(self, st: RoundState) -> dict[str, Any]:
        return {"last_round": st.last_round, "attacker_gain": st.attacker_gain}


class GuardedRoundRegression(RoundRegression):
    """Same consumer, but a round that regresses is refused."""

    name = "oracle-round-regression-guarded"

    def _rejects_regression(self, st: RoundState, round_id: int) -> bool:
        return round_id <= st.last_round
