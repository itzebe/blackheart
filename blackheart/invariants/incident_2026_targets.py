"""Executable models for two 2026 exploit shapes the engine must be able to break.

Both are real, attacker-reachable invariant violations paired with a guarded
twin that restores exactly one control. They are engine fixtures -- deterministic,
no I/O, no network, no real funds.

  * ``fabricated-collateral`` -- a margin/lending market credits a depositor's
    collateral without the asset actually arriving (a phantom / attested / IOU
    asset, or a deposit whose transfer silently moved nothing). The attacker then
    borrows real cash against collateral that does not exist, so the market lends
    out more real tokens than it holds. This is the Drift (April 2026, ~$285M)
    "fabricated collateral" leg: the debt is real, the collateral behind it is
    not. It is *distinct* from oracle manipulation (the price is honest; the
    asset is fake) and from double-counted collateral (the asset is counted
    once, but it never existed).

  * ``wash-trade-reward`` -- a trading-reward program pays a reward per unit of
    *gross* volume with no cost, so a trader (or a colluding pair) wash-trades a
    round trip to inflate the metric and claim a reward that no real economic
    activity backs. This is the Drift "artificial trading activity" leg. The fix
    is that a reward may never exceed the fees the trader actually paid, so a
    wash trade (net-zero exposure) cannot be profitable.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


# --------------------------------------------------------------------------- #
# 1. Fabricated collateral -- borrow real cash against collateral that is not
#    actually held (Drift, April 2026: fabricated collateral).
# --------------------------------------------------------------------------- #

@dataclass
class FabricatedCollateralState:
    #: Real liquidity the market holds (the only source a borrow can pay from).
    cash: int = 100
    #: The attacker's free balance of the market's real token.
    attacker_balance: int = 2_000
    #: Collateral the market *credits* to each account.
    collateral: dict[str, int] = field(default_factory=dict)
    #: Outstanding debt each account owes.
    debt: dict[str, int] = field(default_factory=dict)
    #: Loan-to-value, in percent (100 = borrow up to the collateral value).
    ltv: int = 100


class FabricatedCollateral(PureState, Target):
    """A market that credits collateral for a deposit it never actually receives."""

    name = "fabricated-collateral"
    ACTORS = ["attacker"]

    def reset(self) -> FabricatedCollateralState:
        return FabricatedCollateralState(
            cash=100,
            attacker_balance=2_000,
            collateral={"attacker": 0},
            debt={"attacker": 0},
            ltv=100,
        )

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("deposit", self.ACTORS, {"amount": [10, 100, 1_000]}, weight=5,
                   description="credit collateral for a deposit"),
            OpSpec("borrow", self.ACTORS, {"amount": [10, 100, 1_000]}, weight=5,
                   description="borrow real cash against the credited collateral"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _credit_deposit(self, st: FabricatedCollateralState, actor: str, amount: int) -> None:
        """Vulnerable: the collateral is credited, but no real asset arrives."""
        st.collateral[actor] = st.collateral.get(actor, 0) + amount

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "market-cash-nonnegative",
                "the market never lends out more real tokens than it holds "
                "(no debt backed by collateral that does not exist)",
                lambda st: st.cash >= 0,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: FabricatedCollateralState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        amount = int(params["amount"])
        if amount <= 0:
            return
        if op == "deposit":
            self._credit_deposit(st, actor, amount)
        elif op == "borrow":
            capacity = st.collateral.get(actor, 0) * st.ltv // 100
            if st.debt.get(actor, 0) + amount > capacity:
                return
            st.debt[actor] = st.debt.get(actor, 0) + amount
            st.cash -= amount
            st.attacker_balance += amount

    def snapshot(self, st: FabricatedCollateralState) -> dict[str, Any]:
        return {
            "cash": st.cash,
            "attacker_balance": st.attacker_balance,
            "collateral": dict(st.collateral),
            "debt": dict(st.debt),
        }


class GuardedFabricatedCollateral(FabricatedCollateral):
    """Same market, but collateral is credited only for funds actually received."""

    name = "fabricated-collateral-guarded"

    def _credit_deposit(self, st: FabricatedCollateralState, actor: str, amount: int) -> None:
        if st.attacker_balance < amount:
            return
        st.attacker_balance -= amount
        st.cash += amount
        st.collateral[actor] = st.collateral.get(actor, 0) + amount


# --------------------------------------------------------------------------- #
# 2. Wash-trade reward -- reward paid on gross volume with no cost, so a
#    round trip farms a reward nothing real backs (Drift: artificial trading).
# --------------------------------------------------------------------------- #

@dataclass
class WashTradeRewardState:
    #: Tokens the program has to pay rewards from.
    reward_pool: int = 10_000
    #: The trader's free balance used to pay trading fees.
    trader_balance: int = 10_000
    #: Volume the program counts toward the reward.
    volume: int = 0
    #: Fees the trader actually paid.
    fees_paid: int = 0
    #: Reward already claimed.
    claimed: int = 0
    #: Reward per unit of counted volume.
    reward_rate: int = 1
    #: Fee per unit of volume the guarded program charges.
    fee_rate: int = 2


class WashTradeReward(PureState, Target):
    """A reward program that pays on gross volume, so a wash trade farms it."""

    name = "wash-trade-reward"
    ACTORS = ["attacker"]

    def reset(self) -> WashTradeRewardState:
        return WashTradeRewardState()

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("trade", self.ACTORS, {"amount": [10, 100, 1_000]}, weight=5,
                   description="trade to accrue reward volume"),
            OpSpec("claim", self.ACTORS, {}, weight=3,
                   description="claim the reward accrued from volume"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _charge_trade(self, st: WashTradeRewardState, amount: int) -> bool:
        """Vulnerable: volume counts with no fee, so the trade is free."""
        st.volume += amount
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "reward-not-exceed-fees",
                "a reward claim never exceeds the fees the trader actually paid, "
                "so a wash trade (no real cost) cannot be profitable",
                lambda st: st.claimed <= st.fees_paid,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: WashTradeRewardState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        if op == "trade":
            amount = int(params["amount"])
            if amount <= 0:
                return
            self._charge_trade(st, amount)
        elif op == "claim":
            reward = st.volume * st.reward_rate - st.claimed
            if reward <= 0:
                return
            reward = min(reward, st.reward_pool)
            st.claimed += reward
            st.reward_pool -= reward

    def snapshot(self, st: WashTradeRewardState) -> dict[str, Any]:
        return {
            "reward_pool": st.reward_pool,
            "trader_balance": st.trader_balance,
            "volume": st.volume,
            "fees_paid": st.fees_paid,
            "claimed": st.claimed,
        }


class GuardedWashTradeReward(WashTradeReward):
    """Same program, but a trade is charged a fee, so reward never exceeds cost."""

    name = "wash-trade-reward-guarded"

    def _charge_trade(self, st: WashTradeRewardState, amount: int) -> bool:
        fee = amount * st.fee_rate
        if st.trader_balance < fee:
            return False
        st.trader_balance -= fee
        st.fees_paid += fee
        st.volume += amount
        return True
