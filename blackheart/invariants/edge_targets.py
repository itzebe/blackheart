"""Executable targets for three more universal attack classes.

Each ships a **vulnerable** variant (a real, attacker-reachable invariant
violation) and a **guarded** variant that restores exactly one control. All are
engine fixtures -- deterministic, no I/O, no network, no real funds.

  * ``permit-deadline-bypass`` -- a permit signature is accepted after its
    ``deadline`` because the expiry is never checked, so an old signature is
    replayed long after it should have expired. Distinct from ``permit-replay``
    (no nonce), ``allowance-reuse`` (state), ``signature-malleability`` (encoding)
    and ``cross-chain-signature-replay`` (domain): this is *temporal* validity.
  * ``liquidation-overpay`` -- a liquidation seizes a bonus computed on the debt
    without capping it at the collateral actually held, so the protocol pays out
    more than the position is worth and socialises the loss. Distinct from
    ``portfolio-margin`` (cross-margin LTV/solvency): this is the *payout* math.
  * ``oracle-decimals-mismatch`` -- a price feed's exponent is not the decimals
    the consumer assumes, so the price is off by orders of magnitude and an
    attacker borrows far beyond the collateral's true value. Distinct from
    ``decimals-mismatch`` (a hard-coded *token* decimals value): this is the
    *oracle* scale.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


# --------------------------------------------------------------------------- #
# 1. Permit deadline bypass -- an expired authorization is still accepted
# --------------------------------------------------------------------------- #

@dataclass
class PermitDeadlineState:
    allowance: int = 100
    owner_balance: int = 1000
    spent: int = 0
    deadline: int = 10
    now: int = 0
    nonce_used: bool = False
    expired_uses: int = 0


class PermitDeadlineBypass(PureState, Target):
    """A permit that never checks its deadline."""

    name = "permit-deadline-bypass"
    ACTORS = ["attacker"]

    def reset(self) -> PermitDeadlineState:
        return PermitDeadlineState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("advance", self.ACTORS, {}, weight=5,
                   description="time passes"),
            OpSpec("submit", self.ACTORS, {}, weight=5,
                   description="submit a permit signature"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _valid(self, st: PermitDeadlineState) -> bool:
        """Vulnerable: the deadline is never checked."""
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "no-expired-authorization",
                "an authorization past its deadline is never accepted",
                lambda st: st.expired_uses == 0,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: PermitDeadlineState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op == "advance":
            st.now += 15
            return
        if op != "submit":
            return
        if st.nonce_used or not self._valid(st):
            return
        st.nonce_used = True
        amount = min(st.allowance, st.owner_balance)
        if amount <= 0:
            return
        st.owner_balance -= amount
        st.spent += amount
        if st.now > st.deadline:
            st.expired_uses += 1

    def snapshot(self, st: PermitDeadlineState) -> dict[str, Any]:
        return {
            "allowance": st.allowance,
            "owner_balance": st.owner_balance,
            "spent": st.spent,
            "deadline": st.deadline,
            "now": st.now,
            "nonce_used": st.nonce_used,
            "expired_uses": st.expired_uses,
        }


class GuardedPermitDeadlineBypass(PermitDeadlineBypass):
    """Same permit, but a signature past its deadline is refused."""

    name = "permit-deadline-bypass-guarded"

    def _valid(self, st: PermitDeadlineState) -> bool:
        return st.now <= st.deadline


# --------------------------------------------------------------------------- #
# 2. Liquidation overpay -- a bonus on the debt not capped at the collateral
# --------------------------------------------------------------------------- #

@dataclass
class LiquidationState:
    debt: int = 100
    collateral_value: int = 80
    protocol_cash: int = 1000
    liquidator_cash: int = 0
    initial_cash: int = 1000


class LiquidationOverpay(PureState, Target):
    """A liquidation that seizes a bonus on the debt, ignoring the collateral held."""

    name = "liquidation-overpay"
    ACTORS = ["attacker"]
    BONUS_BPS = 12_000
    BPS_DENOM = 10_000

    def reset(self) -> LiquidationState:
        return LiquidationState(debt=100, collateral_value=80, protocol_cash=1000,
                                liquidator_cash=0, initial_cash=1000)

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("liquidate", self.ACTORS, {}, weight=5,
                   description="liquidate an underwater position"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _seize(self, st: LiquidationState) -> int:
        """Vulnerable: a bonus on the debt, never capped at the collateral held."""
        return st.debt * self.BONUS_BPS // self.BPS_DENOM

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "liquidation-never-drains-protocol",
                "a liquidation never reduces the protocol's value",
                lambda st: st.protocol_cash >= st.initial_cash,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: LiquidationState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "liquidate" or st.debt <= 0:
            return
        seize = self._seize(st)
        debt_before = st.debt
        st.protocol_cash += debt_before - seize
        st.liquidator_cash += seize
        st.debt = 0
        st.collateral_value = 0

    def snapshot(self, st: LiquidationState) -> dict[str, Any]:
        return {
            "debt": st.debt,
            "collateral_value": st.collateral_value,
            "protocol_cash": st.protocol_cash,
            "liquidator_cash": st.liquidator_cash,
            "initial_cash": st.initial_cash,
        }


class GuardedLiquidationOverpay(LiquidationOverpay):
    """Same liquidation, but the seize is capped at the collateral actually held."""

    name = "liquidation-overpay-guarded"

    def _seize(self, st: LiquidationState) -> int:
        return min(st.collateral_value, st.debt * self.BONUS_BPS // self.BPS_DENOM)


# --------------------------------------------------------------------------- #
# 3. Oracle decimals mismatch -- the feed exponent is not the assumed decimals
# --------------------------------------------------------------------------- #

@dataclass
class OracleDecimalState:
    price_raw: int = 10**18
    collateral: int = 1000
    debt: int = 0
    cash: int = 10**6


class OracleDecimalMismatch(PureState, Target):
    """A lending market that divides an 18-decimal feed by an 8-decimal scale."""

    name = "oracle-decimals-mismatch"
    ACTORS = ["attacker"]
    LTV_BPS = 10_000
    BPS_DENOM = 10_000
    ASSUMED_DECIMALS = 8          # the consumer assumes an 8-decimal feed
    TRUE_PRICE = 1                # the feed actually reports $1 at 18 decimals

    def reset(self) -> OracleDecimalState:
        return OracleDecimalState(price_raw=10**18, collateral=1000, debt=0, cash=10**6)

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("borrow", self.ACTORS, {"amount": [500, 1000, 5000]}, weight=5,
                   description="borrow against collateral priced by the feed"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _price(self, st: OracleDecimalState) -> int:
        """Vulnerable: divides by the assumed 8-decimal scale, inflating the price."""
        return st.price_raw // (10 ** self.ASSUMED_DECIMALS)

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "no-overborrow",
                "debt never exceeds the collateral at the feed's true price",
                lambda st: st.debt <= st.collateral * self.TRUE_PRICE,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: OracleDecimalState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "borrow":
            return
        price = self._price(st)
        headroom = st.collateral * price * self.LTV_BPS // self.BPS_DENOM - st.debt
        max_borrow = max(0, headroom)
        borrowed = min(int(params["amount"]), max_borrow, st.cash)
        if borrowed <= 0:
            return
        st.debt += borrowed
        st.cash -= borrowed

    def snapshot(self, st: OracleDecimalState) -> dict[str, Any]:
        return {
            "price_raw": st.price_raw,
            "collateral": st.collateral,
            "debt": st.debt,
            "cash": st.cash,
        }


class GuardedOracleDecimalMismatch(OracleDecimalMismatch):
    """Same market, but the price is scaled by the feed's real 18 decimals."""

    name = "oracle-decimals-mismatch-guarded"

    def _price(self, st: OracleDecimalState) -> int:
        return st.price_raw // (10 ** 18)
