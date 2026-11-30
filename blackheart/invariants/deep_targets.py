"""Executable targets for three more universal attack classes.

Each ships a **vulnerable** variant (a real, attacker-reachable invariant
violation) and a **guarded** variant that restores exactly one control, so the
contrast isolates the defect. All are engine fixtures -- deterministic, no I/O,
no network, no real funds.

  * ``oracle-staleness`` -- a lending market prices collateral off an oracle but
    never checks the feed's freshness, so after the real price crashes the stale
    (too-high) feed still lets an attacker borrow far beyond the collateral's true
    value. Distinct from ``oracle`` (a *manipulable* spot price): here the feed is
    honest but old.
  * ``allowance-reuse`` -- a spend path checks the request against the *total*
    allowance instead of the *remaining* allowance and never tracks it down, so a
    single approval is spent repeatedly. Distinct from ``permit`` (a signed,
    single-use authorization): here the approval is on-chain state.
  * ``readonly-reentrancy`` -- a vault's price view is read *during* a withdrawal
    callback, before the withdrawal is settled, so the view reports an inflated
    price and an external consumer lends against it. Distinct from
    ``callback-reentrancy`` (state-changing reentrancy): the state is consistent
    again after the callback; only the *read* was wrong.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target


# --------------------------------------------------------------------------- #
# 1. Oracle staleness -- lending against a feed nobody refreshed
# --------------------------------------------------------------------------- #

@dataclass
class StaleOracleState:
    clock: int = 0
    updated_at: int = 0
    oracle_price: int = 100        # the feed's last published price
    true_price: int = 100          # real value; crashes once the market moves
    collateral: dict[str, int] = field(default_factory=dict)
    debt: dict[str, int] = field(default_factory=dict)
    cash: int = 1000
    stale_borrows: int = 0
    bad_debt: int = 0


class OracleStalenessMarket(PureState, Target):
    """A lending market that never checks how old its price feed is."""

    name = "oracle-staleness"
    ACTORS = ["attacker"]
    LTV_BPS = 5000
    BPS_DENOM = 10_000
    MAX_STALENESS = 0              # a feed is fresh only on the tick it was updated

    def reset(self) -> StaleOracleState:
        st = StaleOracleState()
        st.clock = 0
        st.updated_at = 0
        st.oracle_price = 100
        st.true_price = 100
        st.collateral = {"attacker": 10}
        st.debt = {"attacker": 0}
        st.cash = 1000
        st.stale_borrows = 0
        st.bad_debt = 0
        return st

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("tick", self.ACTORS, {}, weight=5,
                   description="advance the clock; the market price moves"),
            OpSpec("borrow", self.ACTORS, {"amount": [100, 250, 500]}, weight=5,
                   description="borrow against collateral priced by the feed"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _may_borrow(self, st: StaleOracleState) -> bool:
        """Vulnerable: the feed's age is never checked."""
        return True

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "no-loan-against-stale-price",
                "collateral is never valued by a feed older than the staleness bound",
                lambda st: st.stale_borrows == 0,
                severity_if_broken="high",
            ),
            InvariantSpec(
                "no-unbacked-debt",
                "outstanding debt never exceeds the collateral's true value at LTV",
                lambda st: st.bad_debt == 0,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: StaleOracleState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op == "tick":
            st.clock += 1
            if st.clock >= 1:
                st.true_price = 50          # the market crashed; the feed is now stale
            return
        if op != "borrow":
            return
        stale = (st.clock - st.updated_at) > self.MAX_STALENESS
        if not self._may_borrow(st):
            return
        headroom = (st.collateral.get(actor, 0) * st.oracle_price * self.LTV_BPS
                    // self.BPS_DENOM) - st.debt.get(actor, 0)
        max_by_oracle = max(0, headroom)
        borrowed = min(int(params["amount"]), max_by_oracle, st.cash)
        if borrowed <= 0:
            return
        st.debt[actor] = st.debt.get(actor, 0) + borrowed
        st.cash -= borrowed
        if stale:
            st.stale_borrows += 1
        true_max = st.collateral.get(actor, 0) * st.true_price * self.LTV_BPS // self.BPS_DENOM
        if st.debt[actor] > true_max:
            st.bad_debt = st.debt[actor] - true_max

    def snapshot(self, st: StaleOracleState) -> dict[str, Any]:
        return {
            "clock": st.clock,
            "updated_at": st.updated_at,
            "oracle_price": st.oracle_price,
            "true_price": st.true_price,
            "collateral": dict(st.collateral),
            "debt": dict(st.debt),
            "cash": st.cash,
            "stale_borrows": st.stale_borrows,
            "bad_debt": st.bad_debt,
        }


class GuardedOracleStalenessMarket(OracleStalenessMarket):
    """Same market, but a borrow is refused when the feed is older than the bound."""

    name = "oracle-staleness-guarded"

    def _may_borrow(self, st: StaleOracleState) -> bool:
        return (st.clock - st.updated_at) <= self.MAX_STALENESS


# --------------------------------------------------------------------------- #
# 2. Allowance reuse -- one approval, spent many times
# --------------------------------------------------------------------------- #

@dataclass
class AllowanceState:
    approved: int = 100
    spent: int = 0
    owner_balance: int = 1000
    spender_wallet: int = 0


class AllowanceReuseToken(PureState, Target):
    """A token whose spend path checks the total allowance, not the remainder."""

    name = "allowance-reuse"
    ACTORS = ["attacker"]          # the spender is the attacker

    def reset(self) -> AllowanceState:
        return AllowanceState(approved=100, spent=0, owner_balance=1000, spender_wallet=0)

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("spend", self.ACTORS, {"amount": [10, 50, 100]}, weight=5,
                   description="spend the owner's allowance"),
        ]

    # -- the only difference between the vulnerable and guarded models -- #
    def _may_spend(self, st: AllowanceState, amount: int) -> bool:
        """Vulnerable: checks the request against the *total* approval."""
        return amount <= st.approved

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "single-approval-not-exceeded",
                "cumulative spend never exceeds the one approval granted",
                lambda st: st.spent <= st.approved,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: AllowanceState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op != "spend":
            return
        amount = int(params["amount"])
        if amount <= 0 or amount > st.owner_balance:
            return
        if not self._may_spend(st, amount):
            return
        st.owner_balance -= amount
        st.spender_wallet += amount
        st.spent += amount

    def snapshot(self, st: AllowanceState) -> dict[str, Any]:
        return {
            "approved": st.approved,
            "spent": st.spent,
            "owner_balance": st.owner_balance,
            "spender_wallet": st.spender_wallet,
        }


class GuardedAllowanceReuseToken(AllowanceReuseToken):
    """Same token, but a spend is checked against the *remaining* allowance."""

    name = "allowance-reuse-guarded"

    def _may_spend(self, st: AllowanceState, amount: int) -> bool:
        return amount <= st.approved - st.spent


# --------------------------------------------------------------------------- #
# 3. Read-only reentrancy -- a price view read mid-callback
# --------------------------------------------------------------------------- #

@dataclass
class ReadOnlyState:
    assets: int = 1000
    total_shares: int = 1000
    attacker_lp: int = 500          # LP the attacker can withdraw (to trigger)
    collateral_shares: int = 400    # attacker's LP held by the consumer
    debt: int = 0
    cash: int = 1000
    mid_callback: bool = False
    pending_assets: int = 0
    cached_price: int = 1000        # last settled price, scaled by 1000
    bad_debt: int = 0


class ReadOnlyReentrancyVault(PureState, Target):
    """A vault whose price view is inconsistent while a withdrawal is in flight."""

    name = "readonly-reentrancy"
    ACTORS = ["attacker"]
    LTV_BPS = 5000
    BPS_DENOM = 10_000
    PRICE_SCALE = 1000

    def reset(self) -> ReadOnlyState:
        st = ReadOnlyState()
        st.assets = 1000
        st.total_shares = 1000
        st.attacker_lp = 500
        st.collateral_shares = 400
        st.debt = 0
        st.cash = 1000
        st.mid_callback = False
        st.pending_assets = 0
        st.cached_price = 1000
        st.bad_debt = 0
        return st

    def ops(self) -> list[OpSpec]:
        return [
            OpSpec("withdraw", self.ACTORS, {"shares": [100, 250, 500]}, weight=5,
                   description="withdraw LP; the vault sends assets after the callback"),
            OpSpec("borrow", self.ACTORS, {"amount": [100, 200, 400]}, weight=5,
                   description="borrow against LP collateral valued by the vault's price view"),
            OpSpec("settle", self.ACTORS, {}, weight=2,
                   description="finish the withdrawal and settle the price"),
        ]

    def _raw_price(self, st: ReadOnlyState) -> int:
        if st.total_shares == 0:
            return st.cached_price
        return st.assets * self.PRICE_SCALE // st.total_shares

    # -- the only difference between the vulnerable and guarded models -- #
    def _price(self, st: ReadOnlyState) -> int:
        """Vulnerable: the view reports the raw (mid-callback) ratio."""
        return self._raw_price(st)

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "no-lend-on-inconsistent-price",
                "a consumer never lends more than the collateral's settled value at LTV",
                lambda st: st.bad_debt == 0,
                severity_if_broken="high",
            ),
        ]

    def step(self, st: ReadOnlyState, op: str, actor: str, params: dict[str, Any]) -> None:
        if op == "withdraw":
            shares = min(int(params["shares"]), st.attacker_lp)
            if shares <= 0:
                return
            price_before = self._raw_price(st)
            st.pending_assets += shares * price_before // self.PRICE_SCALE
            st.total_shares -= shares
            st.attacker_lp -= shares
            st.mid_callback = True
        elif op == "borrow":
            price = self._price(st)
            collateral_value = st.collateral_shares * price // self.PRICE_SCALE
            headroom = collateral_value * self.LTV_BPS // self.BPS_DENOM - st.debt
            max_borrow = max(0, headroom)
            borrowed = min(int(params["amount"]), max_borrow, st.cash)
            if borrowed <= 0:
                return
            st.debt += borrowed
            st.cash -= borrowed
            true_value = st.collateral_shares * st.cached_price // self.PRICE_SCALE
            true_max = true_value * self.LTV_BPS // self.BPS_DENOM
            if st.debt > true_max:
                st.bad_debt = st.debt - true_max
        elif op == "settle":
            if not st.mid_callback:
                return
            st.assets -= st.pending_assets
            st.pending_assets = 0
            st.mid_callback = False
            st.cached_price = self._raw_price(st)

    def snapshot(self, st: ReadOnlyState) -> dict[str, Any]:
        return {
            "assets": st.assets,
            "total_shares": st.total_shares,
            "attacker_lp": st.attacker_lp,
            "collateral_shares": st.collateral_shares,
            "debt": st.debt,
            "cash": st.cash,
            "mid_callback": st.mid_callback,
            "cached_price": st.cached_price,
            "bad_debt": st.bad_debt,
        }


class GuardedReadOnlyReentrancyVault(ReadOnlyReentrancyVault):
    """Same vault, but the price view returns the last settled price mid-callback."""

    name = "readonly-reentrancy-guarded"

    def _price(self, st: ReadOnlyState) -> int:
        return st.cached_price if st.mid_callback else self._raw_price(st)
