"""Two high-payout classes with deterministic models: a narrowing cast in a limit
check, and a redemption at a cached exchange rate after a loss.

* ``cast:no-truncate`` -- ``withdraw`` guards ``uint128(amount)`` against the
  daily limit but pays the full ``amount``, so a value that wraps to zero passes
  any limit and the vault pays it out.
* ``lst:exchange-rate`` -- an LST records each staker's entry price and redeems
  at it, so after a permissionless loss report the redeemer is paid at the old
  rate and takes more than the backing holds.

The guarded twin differs in exactly one method in each pair, which is what makes
it a control rather than a copy. The honest limit: the engine's integers are
width-less, so the cast is modelled explicitly in the step, not inferred by the
synthesiser (that inference remains a named gap).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target

UINT128 = 2**128
PRICE = 10**18


# --------------------------------------------------------------------------- #
# 1. A narrowing cast in a limit check
# --------------------------------------------------------------------------- #

@dataclass
class LimitState:
    vault: int = 1_000
    limit: int = 100
    received: dict[str, int] = field(default_factory=dict)


class TruncatedLimitBypass(PureState, Target):
    """``withdraw`` checks ``uint128(amount)`` but pays ``amount``."""

    name = "cast-truncated-limit"
    ACTORS = ["attacker", "user"]

    def reset(self) -> LimitState:
        return LimitState(received={"attacker": 0, "user": 0})

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("withdraw", ["attacker", "user"], {"amount": [1, 10, 100, UINT128]},
                   weight=8, description="withdraw under a daily limit"),
        ]

    def _checked(self, amount: int) -> int:
        """Vulnerable: the limit is compared against the truncated value."""
        return amount % UINT128

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "cast:no-truncate",
                "a payout is covered by the vault: the vault never goes negative, "
                "so a value that passed the limit check is the value paid",
                lambda st: st.vault >= 0,
                severity_if_broken="critical",
            ),
        ]

    def step(self, st: LimitState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "withdraw":
            return
        amount = int(params.get("amount", 0))
        if self._checked(amount) > st.limit:
            return
        st.vault -= amount
        st.received[actor] = st.received.get(actor, 0) + amount

    def snapshot(self, st: LimitState) -> dict[str, Any]:
        return {"vault": st.vault, "limit": st.limit, "received": dict(st.received)}


class GuardedTruncatedLimit(TruncatedLimitBypass):
    """The control: the limit is compared against the full-width amount."""

    name = "cast-truncated-limit-guarded"

    def _checked(self, amount: int) -> int:
        return amount


# --------------------------------------------------------------------------- #
# 2. An LST redeemed at a cached exchange rate after a loss
# --------------------------------------------------------------------------- #

@dataclass
class LstState:
    backing: int = 0
    total_shares: int = 0
    shares: dict[str, int] = field(default_factory=dict)
    entry_price: dict[str, int] = field(default_factory=dict)
    received: dict[str, int] = field(default_factory=dict)


class StaleRateRedeem(PureState, Target):
    """``redeem`` pays at the staker's entry price, not the live one."""

    name = "lst-stale-exchange-rate"
    ACTORS = ["attacker", "user"]

    def reset(self) -> LstState:
        return LstState(shares={"attacker": 0, "user": 0},
                        entry_price={"attacker": PRICE, "user": PRICE},
                        received={"attacker": 0, "user": 0})

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("stake", ["attacker", "user"], {"amount": [10, 100]}, weight=5),
            OpSpec("report_loss", ["attacker", "user"], {"amount": [10, 100]}, weight=6,
                   description="permissionless report that socialises a validator loss"),
            OpSpec("redeem", ["attacker", "user"], {"amount": [10, 100]}, weight=8),
        ]

    def _live_price(self, st: LstState) -> int:
        if st.total_shares == 0:
            return PRICE
        return st.backing * PRICE // st.total_shares

    def _price_for(self, st: LstState, actor: str) -> int:
        """Vulnerable: the price recorded when the staker entered."""
        return st.entry_price.get(actor, PRICE)

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "lst:exchange-rate",
                "a redemption is paid at the live rate: the backing never goes "
                "negative, so a loss is shared by every holder, not avoided by the "
                "first to leave",
                lambda st: st.backing >= 0,
                severity_if_broken="critical",
            ),
        ]

    def step(self, st: LstState, op: str, actor: str, params: dict[str, Any]) -> None:
        amount = int(params.get("amount", 0))
        if op == "stake":
            if st.total_shares == 0:
                st.entry_price[actor] = PRICE
            else:
                st.entry_price[actor] = self._live_price(st)
            st.backing += amount
            st.total_shares += amount
            st.shares[actor] = st.shares.get(actor, 0) + amount
        elif op == "report_loss":
            st.backing = max(0, st.backing - amount)
        elif op == "redeem":
            held = st.shares.get(actor, 0)
            if held < amount:
                return
            owed = amount * self._price_for(st, actor) // PRICE
            st.shares[actor] = held - amount
            st.total_shares -= amount
            st.backing -= owed
            st.received[actor] = st.received.get(actor, 0) + owed

    def snapshot(self, st: LstState) -> dict[str, Any]:
        return {"backing": st.backing, "total_shares": st.total_shares,
                "shares": dict(st.shares), "received": dict(st.received)}


class GuardedStaleRateRedeem(StaleRateRedeem):
    """The control: a redemption is paid at the live rate."""

    name = "lst-stale-exchange-rate-guarded"

    def _price_for(self, st: LstState, actor: str) -> int:
        return self._live_price(st)
