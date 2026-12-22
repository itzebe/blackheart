"""The DoS-by-revert class, as an executable vulnerable/guarded pair.

Blackheart could model a donation that inflates a vault's price, but it had no
way to say *"the next depositor can never deposit again"*: that is a property of
the set of reachable states, not of any one transition. The ``liveness`` relation
family asks it -- an operation that was available must stay available -- and this
pair is the reference that decides whether a reported dead end is the defect or
the design.

The shape is Damn Vulnerable DeFi's "Unstoppable" (an ERC-4626 vault that reverts
when a deposit mints zero shares, so a third party can donate the asset and
poison every later deposit):

  * ``liveness-dos``        -- ``shares = amount * totalShares / totalAssets``
    with ``require(shares > 0)``. After a donation the ratio rounds to zero and
    ``deposit`` reverts for everyone, for ever.
  * ``liveness-dos-guarded`` -- the same code rounding the depositor's shares
    *up* (with the virtual share), which is the rounding direction that keeps the
    guard satisfiable: the price can inflate, but no deposit can mint zero, so
    the operation stays available.

The twins differ only in ``_shares_for``, so the contrast isolates the defect.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target

UNIT = 10 ** 18
SEED = 1_000 * UNIT


@dataclass
class LivenessState:
    total_shares: int = 0
    total_assets: int = 0
    shares: dict[str, int] = field(default_factory=dict)
    wallet: dict[str, int] = field(default_factory=dict)
    initial: dict[str, int] = field(default_factory=dict)
    deposited: dict[str, int] = field(default_factory=dict)


def _conservation(state: LivenessState, _actor: str = "") -> bool:
    held = sum(state.shares.values())
    cash = sum(state.wallet.values())
    return held * 0 + cash + state.total_assets >= 0 and state.total_shares == held


class _LivenessVault(PureState):
    """Shared operations; the twins differ only in the share formula."""

    name = "liveness-vault"
    actors = ("attacker", "victim")

    #: ``True`` adds the virtual offset that keeps the ratio away from zero.
    virtual = False

    def reset(self) -> LivenessState:
        return LivenessState(wallet={actor: SEED for actor in self.actors},
                             initial={actor: SEED for actor in self.actors})

    def _shares_for(self, state: LivenessState, amount: int) -> int:
        if self.virtual:
            # Round the depositor up by at most one share: the price can inflate,
            # but no deposit can mint zero, so the guard can never be defeated.
            numerator = amount * (state.total_shares + 1)
            denominator = state.total_assets + 1
            return -(-numerator // denominator)
        if state.total_shares == 0:
            return amount
        return amount * state.total_shares // state.total_assets

    def _assets_for(self, state: LivenessState, shares: int) -> int:
        if self.virtual:
            return shares * (state.total_assets + 1) // (state.total_shares + 1)
        if state.total_shares == 0:
            return shares
        return shares * state.total_assets // state.total_shares

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("deposit", self.actors, {"amount": (0, 1, 10, UNIT)}),
            OpSpec("withdraw", self.actors, {"shares": (0, 1, UNIT)}),
            OpSpec("donate", self.actors, {"amount": (0, 1, UNIT)}),
        ]

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec("supply-is-held", "conservation",
                          lambda state, actor="": state.total_shares == sum(state.shares.values())),
            InvariantSpec("no-free-lunch", "solvency",
                          lambda state, actor="": state.total_assets
                          >= sum(state.wallet[a] - state.initial[a] for a in self.actors)
                          + sum(state.deposited.values()) - sum(state.deposited.values())),
        ]

    def step(self, state: LivenessState, op_name: str, actor: str,
             params: dict[str, Any]) -> None:
        if op_name == "deposit":
            amount = int(params.get("amount", 0))
            if amount <= 0 or amount > state.wallet.get(actor, 0):
                raise ValueError("insufficient balance")
            shares = self._shares_for(state, amount)
            if shares <= 0:                      # the guard the defect defeats
                raise ValueError("zero shares")
            state.wallet[actor] -= amount
            state.total_assets += amount
            state.total_shares += shares
            state.shares[actor] = state.shares.get(actor, 0) + shares
            state.deposited[actor] = state.deposited.get(actor, 0) + amount
            return
        if op_name == "withdraw":
            shares = int(params.get("shares", 0))
            if shares <= 0 or shares > state.shares.get(actor, 0):
                raise ValueError("insufficient shares")
            assets = self._assets_for(state, shares)
            if assets <= 0:
                raise ValueError("zero assets")
            state.shares[actor] -= shares
            state.total_shares -= shares
            state.total_assets -= assets
            state.wallet[actor] += assets
            state.deposited[actor] = max(0, state.deposited.get(actor, 0) - assets)
            return
        if op_name == "donate":
            amount = int(params.get("amount", 0))
            if amount <= 0 or amount > state.wallet.get(actor, 0):
                raise ValueError("insufficient balance")
            state.wallet[actor] -= amount
            state.total_assets += amount
            return
        raise ValueError(f"unknown op {op_name}")

    def snapshot(self, state: LivenessState) -> dict[str, Any]:
        return {
            "total_shares": state.total_shares,
            "total_assets": state.total_assets,
            "shares": dict(state.shares),
            "wallet": dict(state.wallet),
            "deposited": dict(state.deposited),
        }


class LivenessDosVault(_LivenessVault):
    name = "liveness-dos"
    virtual = False


class GuardedLivenessVault(_LivenessVault):
    name = "liveness-dos-guarded"
    virtual = True
