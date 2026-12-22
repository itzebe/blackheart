"""The capital-gated class, as an executable vulnerable/guarded pair.

The Morpho/SynFutures incident in one paragraph: an actor with $7 borrowed
$284,924,430 with no collateral, used it to move two pools' prices on Base,
drained $615K -- 28% of everything the protocol held -- and repaid the loan in
the same second for $0.77 of gas. Nothing was missing a guard. The protocol
valued a position at a price the attacker's *temporary* capital could set, and an
attacker's own balance is irrelevant to whether that is possible.

The pair is the smallest faithful model:

  * ``flash-atomic-drain`` -- ``claim`` pays the entitlement at the **live** pool
    price. A borrower moves that price with the loan, claims the protocol's
    reserve, swaps the principal back and repays. Own capital: 7.
  * ``flash-atomic-drain-guarded`` -- the same code paying at the price **recorded
    when the entitlement was taken**, so a price moved after it changes nothing.
    The twins differ in ``_owed``, so the contrast isolates the defect.

The pool is a constant-product AMM with a 30 bps fee, because a round trip that
were free would make the attack costless and the model unfalsifiable: the attacker
must pay real slippage to move the price and move it back.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target

BPS = 10_000
FEE_BPS = 30
SEED_X = 1_000_000
SEED_Y = 1_000_000
#: What the protocol holds for its users: the money an attack can actually take.
BACKING = 615_000
#: The attacker's own wallet, in the incident's own spirit.
POCKET = 7


@dataclass
class FlashState:
    pool_x: int = SEED_X
    pool_y: int = SEED_Y
    quote: dict[str, int] = field(default_factory=dict)     # the actor's y
    base: dict[str, int] = field(default_factory=dict)      # the actor's x
    ent: dict[str, int] = field(default_factory=dict)       # entitlement, quote units
    #: The price the transaction started at. A control that read this would be a
    #: one-block-lagged oracle, which a bundle cannot move; a control that read
    #: the price at *subscription* is defeated by subscribing after the swap, and
    #: measuring that is how this pair earned its second control.
    base_price: int = BPS
    reserve: int = BACKING
    history: dict[str, int] = field(default_factory=dict)   # cumulative payouts

    def price_bp(self) -> int:
        if self.pool_x <= 0:
            return 0
        return self.pool_y * BPS // self.pool_x


class _FlashMarket(PureState):
    name = "flash-market"
    actors = ("attacker", "victim")

    def reset(self) -> FlashState:
        return FlashState(quote={"attacker": POCKET, "victim": 0},
                          base={"attacker": 0, "victim": 0},
                          ent={"victim": BACKING},          # the protocol's users
                          history={"attacker": 0, "victim": 0})

    def _owed(self, state: FlashState, actor: str) -> int:
        return state.ent.get(actor, 0) * self._price_for(state, actor) // BPS

    def _price_for(self, state: FlashState, actor: str) -> int:
        raise NotImplementedError

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("subscribe", self.actors, {"amount": (0, 1, 500_000)}),
            OpSpec("claim", self.actors, {}),
            OpSpec("swap_y_for_x", self.actors, {"amount": (0, 1, 500_000)}),
            OpSpec("swap_x_for_y", self.actors, {"amount": (0, 1, 500_000)}),
        ]

    def invariants(self) -> list[InvariantSpec]:
        def solvent(state: FlashState, _actor: str = "") -> bool:
            owed = sum(self._owed(state, a) for a in self.actors)
            return state.reserve >= owed

        def users_paid(state: FlashState, _actor: str = "") -> bool:
            return state.history.get("victim", 0) + state.ent.get("victim", 0) >= BACKING

        return [InvariantSpec("reserve-covers-claims", "solvency", solvent),
                InvariantSpec("users-backed", "conservation", users_paid)]

    def step(self, state: FlashState, op_name: str, actor: str,
             params: dict[str, Any]) -> None:
        if op_name == "swap_y_for_x":
            # ``amount == 0`` is the contract's own "swap everything" (a max/inf
            # allowance), which is how an atomic bundle sizes its reversal.
            amount = int(params.get("amount", 0)) or state.quote.get(actor, 0)
            if amount <= 0 or amount > state.quote.get(actor, 0):
                raise ValueError("insufficient quote")
            in_after_fee = amount * (BPS - FEE_BPS)
            out = state.pool_x * in_after_fee // (state.pool_y * BPS + in_after_fee)
            if out <= 0:
                raise ValueError("dust out")
            state.quote[actor] -= amount
            state.pool_y += amount
            state.pool_x -= out
            state.base[actor] = state.base.get(actor, 0) + out
            return
        if op_name == "swap_x_for_y":
            amount = int(params.get("amount", 0)) or state.base.get(actor, 0)
            if amount <= 0 or amount > state.base.get(actor, 0):
                raise ValueError("insufficient base")
            in_after_fee = amount * (BPS - FEE_BPS)
            out = state.pool_y * in_after_fee // (state.pool_x * BPS + in_after_fee)
            if out <= 0:
                raise ValueError("dust out")
            state.base[actor] -= amount
            state.pool_x += amount
            state.pool_y -= out
            state.quote[actor] = state.quote.get(actor, 0) + out
            return
        if op_name == "subscribe":
            amount = int(params.get("amount", 0)) or state.quote.get(actor, 0)
            if amount <= 0 or amount > state.quote.get(actor, 0):
                raise ValueError("insufficient quote")
            state.quote[actor] -= amount
            state.reserve += amount
            state.ent[actor] = state.ent.get(actor, 0) + amount
            return
        if op_name == "claim":
            owed = self._owed(state, actor)
            if owed <= 0:
                raise ValueError("nothing to claim")
            pay = min(owed, state.reserve)
            state.reserve -= pay
            state.ent[actor] = 0
            state.quote[actor] = state.quote.get(actor, 0) + pay
            state.history[actor] = state.history.get(actor, 0) + pay
            return
        raise ValueError(f"unknown op {op_name}")

    def snapshot(self, state: FlashState) -> dict[str, Any]:
        return {"quote": dict(state.quote), "base": dict(state.base),
                "ent": dict(state.ent), "reserve": state.reserve,
                "base_price": state.base_price,
                "pool_x": state.pool_x, "pool_y": state.pool_y}


class FlashDrainMarket(_FlashMarket):
    """Pays the entitlement at the live price: the defect."""

    name = "flash-atomic-drain"

    def _price_for(self, state: FlashState, actor: str) -> int:
        return state.price_bp()


class GuardedFlashDrainMarket(_FlashMarket):
    """Pays at the price the transaction started at: the control.

    A one-block lag is the smallest control that actually holds: the attacker's
    swap happens inside the bundle, so it cannot touch a value fixed when the
    bundle started. Reading the price at subscription instead does *not* hold --
    the attacker simply subscribes after moving the price, which this pair
    measured before the control was written.
    """

    name = "flash-atomic-drain-guarded"

    def _price_for(self, state: FlashState, actor: str) -> int:
        return state.base_price
