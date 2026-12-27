"""Executable target for the unvalidated-parameter class.

A live incident feed (~1.4k dated records) names ``Missing Input Validation`` and
``Risk Parameter Abuse`` far more often than any single protocol defect: a value
the contract accepts -- a caller's ``amount``, an operator's ``factor`` -- with no
bound, consumed by an operation that assumes the bound holds. The contract's own
arithmetic is correct; the *parameter* is the defect.

This is the shape where the arithmetic is right and the input is wrong: a
collateral market whose ``collateralFactor`` is set with no ceiling. The factor
is a risk parameter the protocol sets in the ordinary course of business (it is
not the adversary); the **unprivileged** actor is the borrower who then takes a
loan the factor was never meant to allow, leaving debt the collateral cannot
cover. The guarded twin bounds the setter, so the same borrower cannot.

One invariant makes it explicit and persistent:

  * ``debt-covered-by-collateral`` -- ``debt <= collateral`` for every borrower,
    so no position can be opened that the market's own collateral cannot repay.

Vulnerable and guarded differ in exactly one method, :meth:`CollateralMarket._set_factor`:
the vulnerable one accepts any factor, the guarded one refuses one above 100 %.
The model is an engine fixture -- no I/O, no network, no real funds.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target

BPS = 10_000


@dataclass
class MarketState:
    factor: int = 5_000                                 # collateral factor, basis points
    collateral: dict[str, int] = field(default_factory=dict)
    debt: dict[str, int] = field(default_factory=dict)
    wallet: dict[str, int] = field(default_factory=dict)

    def max_borrow(self, actor: str, factor: int) -> int:
        return self.collateral.get(actor, 0) * factor // BPS


class CollateralMarket(PureState, Target):
    """A market whose collateral factor is accepted with no bound."""

    name = "param-unvalidated"
    ACTORS = ["attacker", "user", "operator"]

    def reset(self) -> MarketState:
        st = MarketState()
        st.wallet = {"attacker": 1_000, "user": 1_000, "operator": 0}
        return st

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("set_factor", ["operator"], {"factor": [1_000, 5_000, 20_000, 50_000]},
                   weight=2,
                   description="set the collateral factor (a risk parameter)"),
            OpSpec("deposit", ["attacker", "user"], {"amount": [100, 1_000]}, weight=3,
                   description="post collateral"),
            OpSpec("borrow", ["attacker", "user"], {"amount": [100, 1_000, 2_000]},
                   weight=5,
                   description="borrow against the posted collateral"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _set_factor(self, st: MarketState, factor: int) -> bool:
        """Vulnerable: any factor is accepted, including one above 100 %."""
        st.factor = factor
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "debt-covered-by-collateral",
                "a borrower's debt never exceeds the collateral securing it, so the "
                "market cannot be left with debt its own collateral cannot repay",
                lambda st: all(st.debt.get(a, 0) <= st.collateral.get(a, 0)
                               for a in set(st.debt) | set(st.collateral)),
                severity_if_broken="critical",
            ),
        ]

    def step(self, st: MarketState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op == "set_factor":
            self._set_factor(st, int(params["factor"]))
        elif op == "deposit":
            amount = min(int(params["amount"]), st.wallet.get(actor, 0))
            if amount <= 0:
                return
            st.wallet[actor] -= amount
            st.collateral[actor] = st.collateral.get(actor, 0) + amount
        elif op == "borrow":
            amount = int(params["amount"])
            if amount <= 0 or amount > st.max_borrow(actor, st.factor):
                return
            st.debt[actor] = st.debt.get(actor, 0) + amount
            st.wallet[actor] = st.wallet.get(actor, 0) + amount

    def snapshot(self, st: MarketState) -> dict[str, Any]:
        return {
            "factor": st.factor,
            "collateral": dict(st.collateral),
            "debt": dict(st.debt),
            "wallet": dict(st.wallet),
        }


class GuardedCollateralMarket(CollateralMarket):
    """The control: the setter refuses a factor above 100 %."""

    name = "param-unvalidated-guarded"

    def _set_factor(self, st: MarketState, factor: int) -> bool:
        """Guarded: a factor above 100 % is refused, so debt can never exceed collateral."""
        if factor <= 0 or factor > BPS:
            return False
        st.factor = factor
        return True
