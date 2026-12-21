"""A market-manipulation sandbox: fund, manipulate, extract, price the result.

The pricing modules answer a single question each (what does this sandwich net,
what does this donation mint). This module is the *scenario* layer over them:
declare a market's state and an attacker's steps, run them in order, and read one
number -- what the attacker is worth at the end, net of gas and bribe, in the
scenario's own unit.

Three rules make the number trustworthy:

  * **No invented value.** Every asset is priced by the scenario. An asset with no
    price makes the result ``INCOMPLETE``; it is never assumed to be worth one.
  * **No invented step.** A step whose kind or parameters the venue cannot model
    makes the result ``INCOMPLETE`` with the reason, never a silent no-op that
    would read as "the attack did nothing".
  * **No invented profit.** ``PROFITABLE`` requires a positive net after the
    costs the scenario declares. A gross gain smaller than the gas is
    ``UNPROFITABLE``, because on chain it is.

The verdict is a *priced hypothesis*. It says what the model computes, not that a
deployed protocol is exploitable: the deployment binding and the reproduction are
separate gates.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from ..venues.amm import Pool, get_amount_out

PROFITABLE = "PROFITABLE"
UNPROFITABLE = "UNPROFITABLE"
INCOMPLETE = "INCOMPLETE"

VENUES = ("constant_product", "erc4626", "lending", "orderbook", "staking",
          "bridge", "perp", "governance", "univ4", "intent")


@dataclass(frozen=True)
class Step:
    """One attacker action. ``params`` is venue-specific and validated by it."""

    kind: str
    params: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"kind": self.kind, "params": dict(self.params)}


@dataclass
class Scenario:
    venue: str
    state: dict[str, Any]
    steps: tuple[Step, ...]
    #: Assets the attacker starts with, and their amounts.
    holdings: dict[str, int] = field(default_factory=dict)
    #: Wei per unit for every asset the scenario touches.
    prices: dict[str, int] = field(default_factory=dict)
    gas_units: int = 0
    gas_price_wei: int = 0
    bribe_bps: int = 0
    unit: str = "wei"

    @classmethod
    def from_dict(cls, data: dict) -> "Scenario":
        return cls(
            venue=str(data.get("venue", "")),
            state=dict(data.get("state", {})),
            steps=tuple(Step(kind=s["kind"], params=dict(s.get("params", {})))
                        for s in data.get("steps", [])),
            holdings={k: int(v) for k, v in (data.get("holdings") or {}).items()},
            prices={k: int(v) for k, v in (data.get("prices") or {}).items()},
            gas_units=int(data.get("gas_units", 0)),
            gas_price_wei=int(data.get("gas_price_wei", 0)),
            bribe_bps=int(data.get("bribe_bps", 0)),
            unit=str(data.get("unit", "wei")),
        )

    def to_dict(self) -> dict:
        return {
            "venue": self.venue,
            "state": dict(self.state),
            "steps": [s.to_dict() for s in self.steps],
            "holdings": dict(self.holdings),
            "prices": dict(self.prices),
            "gas_units": self.gas_units,
            "gas_price_wei": self.gas_price_wei,
            "bribe_bps": self.bribe_bps,
            "unit": self.unit,
        }


@dataclass
class StepResult:
    kind: str
    detail: str
    #: Signed change in the attacker's priced value, in the scenario's unit.
    delta: int = 0
    note: str = ""

    def to_dict(self) -> dict:
        return {"kind": self.kind, "detail": self.detail, "delta": self.delta,
                "note": self.note}


@dataclass
class ScenarioResult:
    venue: str
    verdict: str
    steps: list[StepResult] = field(default_factory=list)
    gross: int = 0
    gas: int = 0
    bribe: int = 0
    net: int = 0
    start_value: int = 0
    end_value: int = 0
    notes: list[str] = field(default_factory=list)
    unit: str = "wei"

    @property
    def profitable(self) -> bool:
        return self.verdict == PROFITABLE

    def to_dict(self) -> dict:
        return {
            "venue": self.venue,
            "verdict": self.verdict,
            "profitable": self.profitable,
            "steps": [s.to_dict() for s in self.steps],
            "gross": self.gross,
            "gas": self.gas,
            "bribe": self.bribe,
            "net": self.net,
            "start_value": self.start_value,
            "end_value": self.end_value,
            "notes": list(self.notes),
            "unit": self.unit,
        }


class _Ledger:
    """Attacker holdings plus the scenario's prices, and the arithmetic on them."""

    def __init__(self, scenario: Scenario) -> None:
        self.holdings: dict[str, int] = dict(scenario.holdings)
        self.prices = dict(scenario.prices)
        self.unpriced: set[str] = set()

    def add(self, asset: str, amount: int) -> None:
        self.holdings[asset] = self.holdings.get(asset, 0) + amount

    def take(self, asset: str, amount: int) -> bool:
        """Remove ``amount`` if the ledger holds it; never go negative."""
        if self.holdings.get(asset, 0) < amount:
            return False
        self.holdings[asset] -= amount
        return True

    def value(self) -> int | None:
        total = 0
        for asset, amount in self.holdings.items():
            if amount == 0:
                continue
            price = self.prices.get(asset)
            if price is None:
                self.unpriced.add(asset)
                continue
            total += amount * price
        return None if self.unpriced else total


# --------------------------------------------------------------------------- #
# Venue models
# --------------------------------------------------------------------------- #


def _constant_product(scenario: Scenario, ledger: _Ledger,
                      results: list[StepResult]) -> None:
    state = scenario.state
    pool = Pool(int(state["reserve_x"]), int(state["reserve_y"]),
                int(state.get("fee_bps", 30)))
    x, y = state.get("asset_x", "x"), state.get("asset_y", "y")
    for step in scenario.steps:
        if step.kind == "swap":
            direction = step.params.get("direction", "x->y")
            asset_in, asset_out = ((x, y) if direction == "x->y" else (y, x))
            amount = _amount(step.params.get("amount", 0), ledger.holdings, asset_in)
            if amount <= 0:
                results.append(StepResult("swap", "no amount", note="amount must be positive"))
                continue
            if not ledger.take(asset_in, amount):
                results.append(StepResult(
                    "swap", f"attacker lacks {amount} {asset_in}",
                    note="the scenario must fund the swap; capital is not invented"))
                continue
            out, pool = _swap(pool, direction, amount)
            ledger.add(asset_out, out)
            results.append(StepResult("swap", f"{amount} {asset_in} -> {out} {asset_out}"))
        elif step.kind == "victim_swap":
            direction = step.params.get("direction", "x->y")
            amount = int(step.params.get("amount", 0))
            _out, pool = _swap(pool, direction, amount)
            results.append(StepResult(
                "victim_swap", f"victim traded {amount} ({direction})",
                note="victim flow moves the price and is not the attacker's value"))
        elif step.kind == "donate":
            amount = int(step.params.get("amount", 0))
            if not ledger.take(x, amount):
                results.append(StepResult("donate", f"attacker lacks {amount} {x}"))
                continue
            pool = pool.with_reserves(pool.reserve_x + amount, pool.reserve_y)
            results.append(StepResult(
                "donate", f"donated {amount} {x} to the pool",
                note="a donation raises the price for the next trade; it is a cost, "
                     "not a gain"))
        else:
            results.append(StepResult(step.kind, "not modelled by constant_product",
                                      note="unmodelled step"))
            ledger.unpriced.add(f"step:{step.kind}")
    # The pool's final reserves are not the attacker's; nothing to settle.
    del scenario, x, y


def _amount(value: Any, holdings: dict[str, int], asset: str) -> int:
    """Resolve a step amount: an int, or ``"all"`` for the whole holding."""
    if value == "all":
        return int(holdings.get(asset, 0))
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _swap(pool: Pool, direction: str, amount_in: int) -> tuple[int, Pool]:
    reserve_in, reserve_out = pool.reserves(direction)
    out = get_amount_out(amount_in, reserve_in, reserve_out, pool.fee_bps)
    if direction == "x->y":
        return out, pool.with_reserves(pool.reserve_x + amount_in, pool.reserve_y - out)
    return out, pool.with_reserves(pool.reserve_x - out, pool.reserve_y + amount_in)


def _erc4626(scenario: Scenario, ledger: _Ledger, results: list[StepResult]) -> None:
    """ERC-4626 share accounting, including the first-depositor donation.

    The share price is ``total_assets / total_shares`` with integer division, which
    is what the vault does: a deposit that would mint zero shares mints zero, and
    the depositor's assets stay in the vault for the existing holders.
    """
    asset = scenario.state.get("asset", "asset")
    total_assets = int(scenario.state.get("total_assets", 0))
    total_shares = int(scenario.state.get("total_shares", 0))
    # Defences a real vault may carry, read from its source by the model builder.
    # A virtual share/asset offset dilutes the donation; a minimum-shares guard
    # rejects the zero-share deposit the attack needs. Both default to 0 (absent).
    virtual_shares = int(scenario.state.get("virtual_shares", 0))
    virtual_assets = int(scenario.state.get("virtual_assets", 0))
    min_shares = int(scenario.state.get("min_shares", 0))

    def to_shares(amount: int) -> int:
        denominator = total_assets + virtual_assets
        if denominator <= 0:
            return amount
        return amount * (total_shares + virtual_shares) // denominator

    def to_assets(shares: int) -> int:
        denominator = total_shares + virtual_shares
        if denominator <= 0:
            return 0
        return shares * (total_assets + virtual_assets) // denominator

    for step in scenario.steps:
        if step.kind == "deposit":
            amount = int(step.params.get("amount", 0))
            shares = to_shares(amount)
            if min_shares and shares < min_shares:
                results.append(StepResult(
                    "deposit",
                    f"{amount} {asset} would mint {shares} shares, below the "
                    f"{min_shares}-share minimum",
                    note="the vault rejects the deposit, so the attack's "
                         "precondition cannot be established"))
                continue
            if not ledger.take(asset, amount):
                results.append(StepResult("deposit", f"attacker lacks {amount} {asset}"))
                continue
            total_assets += amount
            total_shares += shares
            ledger.add("shares", shares)
            results.append(StepResult(
                "deposit", f"{amount} {asset} -> {shares} shares",
                note="zero shares for a non-zero deposit is the donation attack's "
                     "precondition, not a profit on its own"))
        elif step.kind == "donate":
            amount = int(step.params.get("amount", 0))
            if not ledger.take(asset, amount):
                results.append(StepResult("donate", f"attacker lacks {amount} {asset}"))
                continue
            total_assets += amount
            results.append(StepResult(
                "donate", f"donated {amount} {asset} to the vault",
                note="the donation raises the share price for whoever holds shares"))
        elif step.kind == "victim_deposit":
            amount = int(step.params.get("amount", 0))
            shares = to_shares(amount)
            if min_shares and shares < min_shares:
                results.append(StepResult(
                    "victim_deposit",
                    f"victim's {amount} {asset} would mint {shares} shares, below "
                    f"the {min_shares}-share minimum",
                    note="the victim's deposit reverts, so the attacker cannot "
                         "capture it"))
                continue
            total_assets += amount
            total_shares += shares
            results.append(StepResult(
                "victim_deposit", f"victim deposited {amount} {asset} for {shares} shares",
                note="the victim's deposit is the value a donation attack redistributes"))
        elif step.kind == "redeem":
            shares = int(step.params.get("shares", ledger.holdings.get("shares", 0)))
            if shares <= 0 or shares > ledger.holdings.get("shares", 0):
                results.append(StepResult("redeem", f"attacker holds no {shares} shares"))
                continue
            assets = to_assets(shares)
            total_shares -= shares
            total_assets -= assets
            ledger.holdings["shares"] -= shares
            ledger.add(asset, assets)
            results.append(StepResult("redeem", f"{shares} shares -> {assets} {asset}"))
        else:
            results.append(StepResult(step.kind, "not modelled by erc4626",
                                      note="unmodelled step"))
            ledger.unpriced.add(f"step:{step.kind}")


def _lending(scenario: Scenario, ledger: _Ledger, results: list[StepResult]) -> None:
    """Collateral, debt and an oracle the scenario declares.

    ``oracle: "spot"`` prices the collateral from the pool in ``state['pool']`` and
    moves with a swap the attacker makes -- the manipulable case. ``oracle:
    "fixed"`` takes ``state['price']`` and ignores the pool -- the control. That
    difference is the whole point of the model: the same attack must be profitable
    on one and not on the other, or the model proves nothing.
    """
    state = scenario.state
    collateral_asset = state.get("collateral_asset", "collateral")
    debt_asset = state.get("debt_asset", "debt")
    ltv_bps = int(state.get("ltv_bps", 7500))
    pool = None
    if state.get("pool"):
        pool_state = state["pool"]
        pool = Pool(int(pool_state["reserve_x"]), int(pool_state["reserve_y"]),
                    int(pool_state.get("fee_bps", 30)))

    def price() -> int | None:
        if state.get("oracle") == "spot" and pool is not None:
            return pool.reserve_y * 10**18 // pool.reserve_x
        value = state.get("price")
        return int(value) if value is not None else None

    debt = 0
    loans: list[tuple[str, int]] = []
    for step in scenario.steps:
        if step.kind == "flashloan":
            asset = step.params.get("asset", debt_asset)
            amount = _amount(step.params.get("amount", 0), ledger.holdings, asset)
            fee_bps = int(step.params.get("fee_bps", 9))
            ledger.add(asset, amount)
            loans.append((asset, amount + amount * fee_bps // 10_000))
            results.append(StepResult(
                "flashloan", f"borrowed {amount} {asset} for {fee_bps} bps",
                note="repaid at settle; an unpaid loan is a loss, not free capital"))
            continue
        if step.kind == "swap" and pool is not None:
            direction = step.params.get("direction", "x->y")
            asset_in = state.get("asset_x", "x") if direction == "x->y" else state.get("asset_y", "y")
            asset_out = state.get("asset_y", "y") if direction == "x->y" else state.get("asset_x", "x")
            amount = _amount(step.params.get("amount", 0), ledger.holdings, asset_in)
            if not ledger.take(asset_in, amount):
                results.append(StepResult("swap", f"attacker lacks {amount} {asset_in}"))
                continue
            out, pool = _swap(pool, direction, amount)
            ledger.add(asset_out, out)
            results.append(StepResult("swap", f"{amount} {asset_in} -> {out} {asset_out}"))
        elif step.kind == "supply_collateral":
            amount = _amount(step.params.get("amount", 0), ledger.holdings,
                             collateral_asset)
            if not ledger.take(collateral_asset, amount):
                results.append(StepResult("supply_collateral",
                                          f"attacker lacks {amount} {collateral_asset}"))
                continue
            ledger.add("collateral", amount)
            results.append(StepResult("supply_collateral", f"{amount} {collateral_asset}"))
        elif step.kind == "borrow":
            amount = _amount(step.params.get("amount", 0), ledger.holdings, debt_asset)
            spot = price()
            if spot is None:
                results.append(StepResult("borrow", "no oracle price",
                                          note="an unpriced oracle is not a borrowable one"))
                ledger.unpriced.add("oracle")
                continue
            capacity = (ledger.holdings.get("collateral", 0) * spot // 10**18) \
                * ltv_bps // 10_000
            if amount > capacity:
                results.append(StepResult(
                    "borrow", f"{amount} exceeds the {capacity} the collateral supports",
                    note="a borrow beyond LTV reverts on chain"))
                continue
            debt += amount
            ledger.add(debt_asset, amount)
            results.append(StepResult("borrow", f"borrowed {amount} {debt_asset}"))
        elif step.kind == "repay":
            amount = int(step.params.get("amount", debt))
            if not ledger.take(debt_asset, amount):
                results.append(StepResult("repay", f"attacker lacks {amount} {debt_asset}"))
                continue
            debt -= amount
            results.append(StepResult("repay", f"repaid {amount} {debt_asset}"))
        elif step.kind == "withdraw_collateral":
            amount = int(step.params.get("amount", ledger.holdings.get("collateral", 0)))
            if debt > 0:
                results.append(StepResult(
                    "withdraw_collateral", "blocked: debt outstanding",
                    note="the position must be repaid before the collateral moves"))
                continue
            ledger.holdings["collateral"] -= amount
            ledger.add(collateral_asset, amount)
            results.append(StepResult("withdraw_collateral", f"{amount} {collateral_asset}"))
        else:
            results.append(StepResult(step.kind, "not modelled by lending",
                                      note="unmodelled step"))
            ledger.unpriced.add(f"step:{step.kind}")
    for asset, owed in loans:
        ledger.add(asset, -owed)
        results.append(StepResult("settle", f"repaid {owed} {asset} (flash loan)"))
    if debt > 0:
        # The borrowed funds are already in the ledger; an unpaid debt is settled
        # *by* the collateral. Seizing it (up to the debt) is the whole cost, and
        # any collateral above the debt is returned. Subtracting the debt as well
        # would count the loss twice.
        held = ledger.holdings.get("collateral", 0)
        seized = min(held, debt)
        ledger.holdings["collateral"] = held - seized
        results.append(StepResult(
            "settle", f"{debt} {debt_asset} debt outstanding, {seized} collateral seized",
            note="the collateral settles the debt (1:1 in this model); the excess "
                 "is returned, so the loss is counted once"))


def _consume_book(
    levels: list[dict], amount: int
) -> tuple[int, int, list[tuple[dict, int]]]:
    """Walk a mutable book, reducing what is filled; return the fill and the consumption."""
    remaining = max(0, amount)
    filled = 0
    notional = 0
    consumed: list[tuple[dict, int]] = []
    for level in levels:
        if remaining <= 0:
            break
        take = min(remaining, max(0, level["size"]))
        if take:
            filled += take
            notional += take * level["price"]
            level["size"] -= take
            remaining -= take
            consumed.append((level, take))
    levels[:] = [level for level in levels if level["size"] > 0]
    return filled, notional, consumed


def _orderbook(scenario: Scenario, ledger: _Ledger, results: list[StepResult]) -> None:
    """A matching order book: the attacker's ask is filled by the victims' buys.

    ``market_buy``/``market_sell`` consume the book; ``place_ask`` posts the
    attacker's sell; every ``victim_buy`` is a victim's market buy, and the
    attacker is credited for each part of it that fills the attacker's ask,
    across as many victims as the scenario names. The attacker's edge is the
    price a victim pays above the attacker's cost, so a thin book is profitable
    and a deep one is not.
    """
    state = scenario.state
    asks = [{"price": int(level["price"]), "size": int(level["size"]), "mine": False}
            for level in state.get("asks", [])]
    bids = [{"price": int(level["price"]), "size": int(level["size"]), "mine": False}
            for level in state.get("bids", [])]
    base, quote = state.get("base", "base"), state.get("quote", "quote")
    for step in scenario.steps:
        if step.kind == "market_buy":
            amount = int(step.params.get("amount", 0))
            filled, notional, _ = _consume_book(asks, amount)
            if not ledger.take(quote, notional):
                results.append(StepResult("market_buy", "attacker lacks the quote amount"))
                continue
            ledger.add(base, filled)
            results.append(StepResult(
                "market_buy", f"bought {filled} {base} for {notional} {quote}"))
        elif step.kind == "market_sell":
            amount = int(step.params.get("amount", 0))
            filled, notional, _ = _consume_book(bids, amount)
            if not ledger.take(base, filled):
                results.append(StepResult("market_sell", "attacker lacks the base amount"))
                continue
            ledger.add(quote, notional)
            results.append(StepResult(
                "market_sell", f"sold {filled} {base} for {notional} {quote}"))
        elif step.kind == "place_ask":
            price = int(step.params.get("price", 0))
            size = int(step.params.get("size", 0))
            if price <= 0 or size <= 0:
                results.append(StepResult("place_ask", "an ask needs a price and a size"))
                continue
            if size > ledger.holdings.get(base, 0):
                results.append(StepResult(
                    "place_ask", f"attacker holds {ledger.holdings.get(base, 0)} {base}, "
                    f"cannot post {size}"))
                continue
            asks.append({"price": price, "size": size, "mine": True})
            asks.sort(key=lambda level: level["price"])
            results.append(StepResult(
                "place_ask", f"posted {size} {base} at {price} {quote}",
                note="the base backs the ask; it is sold only if a victim's buy reaches it"))
        elif step.kind == "victim_buy":
            amount = int(step.params.get("amount", 0))
            filled, notional, consumed = _consume_book(asks, amount)
            results.append(StepResult(
                "victim_buy", f"victim bought {filled} {base} for {notional} {quote}",
                note="the victim's purchase moves the book; the attacker pays only for its own fill"))
            for level, take in consumed:
                if level.get("mine"):
                    ledger.holdings[base] = ledger.holdings.get(base, 0) - take
                    ledger.add(quote, take * level["price"])
                    results.append(StepResult(
                        "victim_buy",
                        f"the victim filled {take} {base} of the attacker's ask "
                        f"at {level['price']} {quote}"))
        else:
            results.append(StepResult(step.kind, "not modelled by orderbook",
                                      note="unmodelled step"))
            ledger.unpriced.add(f"step:{step.kind}")


def _staking(scenario: Scenario, ledger: _Ledger, results: list[StepResult]) -> None:
    """A reward-per-token staking pool, and the flash-stake it invites.

    In the vulnerable contract ``stake`` raises the balance without settling the
    staker's ``reward_per_token_paid``, so the new balance retroactively earns the
    rewards accrued before it staked; the guarded contract settles first and the
    same sequence earns nothing. The reward is priced in the quote asset and the
    stake is returned, so the attacker's edge is the reward.
    """
    state = scenario.state
    rate = int(state.get("reward_rate", 0))
    period_finish = int(state.get("period_finish", 0))
    last_update = int(state.get("last_update_time", 0))
    rpt_stored = int(state.get("reward_per_token_stored", 0))
    total = int(state.get("total_staked", 0))
    balances = dict(state.get("balances", {}))
    paid = dict(state.get("user_reward_per_token_paid", {}))
    rewards = dict(state.get("rewards", {}))
    now = int(state.get("now", last_update))
    guarded = bool(state.get("guarded", False))
    base, quote = state.get("base", "base"), state.get("quote", "quote")
    scale = 10**18

    def last_time() -> int:
        return min(now, period_finish) if period_finish else now

    def reward_per_token() -> int:
        if total == 0:
            return rpt_stored
        return rpt_stored + (last_time() - last_update) * rate * scale // total

    def earned(actor: str) -> int:
        return (balances.get(actor, 0) * (reward_per_token() - paid.get(actor, 0))
                // scale + rewards.get(actor, 0))

    def settle(actor: str) -> None:
        nonlocal rpt_stored, last_update
        rpt_stored = reward_per_token()
        last_update = last_time()
        rewards[actor] = earned(actor)
        paid[actor] = rpt_stored

    for step in scenario.steps:
        if step.kind == "advance_time":
            now += int(step.params.get("seconds", 0))
            results.append(StepResult("advance_time", f"advanced to {now}"))
        elif step.kind == "stake":
            actor = str(step.params.get("actor", "attacker"))
            amount = int(step.params.get("amount", 0))
            if not ledger.take(base, amount):
                results.append(StepResult("stake", "attacker lacks the stake amount"))
                continue
            if guarded:
                settle(actor)
            balances[actor] = balances.get(actor, 0) + amount
            total += amount
            results.append(StepResult(
                "stake", f"{actor} staked {amount} {base}",
                note="the stake is returned on withdraw; the edge is the reward"))
        elif step.kind == "get_reward":
            actor = str(step.params.get("actor", "attacker"))
            settle(actor)
            reward = rewards.get(actor, 0)
            rewards[actor] = 0
            ledger.add(quote, reward)
            results.append(StepResult("get_reward", f"{actor} claimed {reward} {quote}"))
        elif step.kind == "withdraw":
            actor = str(step.params.get("actor", "attacker"))
            amount = int(step.params.get("amount", 0))
            settle(actor)
            balances[actor] = balances.get(actor, 0) - amount
            total -= amount
            ledger.add(base, amount)
            results.append(StepResult("withdraw", f"{actor} withdrew {amount} {base}"))
        else:
            results.append(StepResult(step.kind, "not modelled by staking",
                                      note="unmodelled step"))
            ledger.unpriced.add(f"step:{step.kind}")


def _bridge(scenario: Scenario, ledger: _Ledger, results: list[StepResult]) -> None:
    """A lock-and-mint bridge, and the message replay it invites.

    ``lock`` backs a message on the source; ``relay`` credits it on the
    destination. The vulnerable relay mints without checking that the message was
    already processed (or that the destination supply stays within the source
    backing), so the attacker relays the same message twice; the guarded relay
    rejects the replay. The destination credit is the attacker's gain, priced in
    the quote asset, and the lock is the attacker's capital.
    """
    state = scenario.state
    locked = int(state.get("source_locked", 0))
    supply = int(state.get("dest_supply", 0))
    processed = set(state.get("processed", []))
    guarded = bool(state.get("guarded", False))
    base, quote = state.get("base", "base"), state.get("quote", "quote")
    for step in scenario.steps:
        if step.kind == "lock":
            amount = int(step.params.get("amount", 0))
            if not ledger.take(base, amount):
                results.append(StepResult("lock", "attacker lacks the amount to lock"))
                continue
            locked += amount
            results.append(StepResult("lock", f"locked {amount} {base}"))
        elif step.kind == "relay":
            message = str(step.params.get("message", ""))
            amount = int(step.params.get("amount", 0))
            if guarded and (message in processed or supply + amount > locked):
                results.append(StepResult(
                    "relay", f"message {message} rejected",
                    note="the guard rejects a replay or an unbacked mint"))
                continue
            supply += amount
            processed.add(message)
            ledger.add(quote, amount)
            results.append(StepResult(
                "relay", f"minted {amount} {quote} for message {message}",
                note="the destination credits the message"))
        elif step.kind == "burn":
            amount = int(step.params.get("amount", 0))
            if amount > supply:
                results.append(StepResult("burn", "the destination holds less than the burn"))
                continue
            supply -= amount
            results.append(StepResult("burn", f"burned {amount} {quote}"))
        else:
            results.append(StepResult(step.kind, "not modelled by bridge",
                                      note="unmodelled step"))
            ledger.unpriced.add(f"step:{step.kind}")


def _perp(scenario: Scenario, ledger: _Ledger, results: list[StepResult]) -> None:
    """A perpetual-futures venue, and the mark-price push it invites.

    ``push`` moves the mark away from the index at the attacker's cost; ``open``
    takes a position at the mark (vulnerable) or the index (guarded); ``revert``
    lets the mark return to the index; ``close`` settles the PnL and the funding.
    The vulnerable venue prices the position at the manipulable mark, so a short
    opened high and closed low profits; the guarded venue prices at the index, so
    the same push only costs the attacker.
    """
    state = scenario.state
    mark = int(state.get("mark_price", 0))
    index = int(state.get("index_price", 0))
    funding_rate = int(state.get("funding_rate", 0))
    guarded = bool(state.get("guarded", False))
    quote = state.get("quote", "quote")
    position = 0
    entry = 0
    funding = 0
    for step in scenario.steps:
        if step.kind == "push":
            delta = int(step.params.get("delta", 0))
            if not ledger.take(quote, delta):
                results.append(StepResult("push", "attacker lacks the push cost"))
                continue
            mark += delta
            results.append(StepResult("push", f"mark pushed to {mark}",
                                      note="the spot impact costs the attacker"))
        elif step.kind == "open":
            size = int(step.params.get("size", 0))
            position = size
            entry = index if guarded else mark
            results.append(StepResult("open", f"opened {size} at {entry}",
                                      note="a guarded venue prices at the index"))
        elif step.kind == "advance_time":
            seconds = int(step.params.get("seconds", 0))
            funding += position * funding_rate * seconds
            results.append(StepResult("advance_time", f"advanced {seconds}s"))
        elif step.kind == "revert":
            mark = index
            results.append(StepResult("revert", f"mark reverted to {index}"))
        elif step.kind == "close":
            price = index if guarded else mark
            pnl = position * (price - entry)
            ledger.add(quote, pnl - funding)
            results.append(StepResult(
                "close", f"closed at {price}: pnl {pnl}, funding {funding}"))
        else:
            results.append(StepResult(step.kind, "not modelled by perp",
                                      note="unmodelled step"))
            ledger.unpriced.add(f"step:{step.kind}")


def _governance(scenario: Scenario, ledger: _Ledger, results: list[StepResult]) -> None:
    """A token-vote governor, and the flash-loan vote it invites.

    ``propose`` records the voting power a guarded governor will use;
    ``flash_loan`` borrows the tokens that carry the vote; ``vote`` counts the
    live balance in the vulnerable governor and the snapshot in the guarded one;
    ``execute`` pays the proposal's value when the vote passes. The attacker
    repays the loan, so the edge is the proposal value a flash loan can pass.
    """
    state = scenario.state
    balances = dict(state.get("balances", {}))
    snapshot: dict[str, int] | None = dict(state["snapshot"]) if state.get("snapshot") else None
    for_votes = int(state.get("for_votes", 0))
    quorum = int(state.get("quorum", 0))
    proposal_value = int(state.get("proposal_value", 0))
    guarded = bool(state.get("guarded", False))
    quote = state.get("quote", "quote")
    executed = False
    for step in scenario.steps:
        if step.kind == "propose":
            if guarded:
                snapshot = dict(balances)
            results.append(StepResult("propose", "proposal created",
                                      note="a guarded governor snapshots the voting power here"))
        elif step.kind == "flash_loan":
            amount = int(step.params.get("amount", 0))
            balances["attacker"] = balances.get("attacker", 0) + amount
            results.append(StepResult("flash_loan", f"borrowed {amount} {quote}"))
        elif step.kind == "vote":
            weight = (snapshot.get("attacker", 0) if snapshot is not None
                      else balances.get("attacker", 0))
            for_votes += weight
            results.append(StepResult("vote", f"voted with {weight} {quote}",
                                      note="a guarded governor uses the snapshot, not the live balance"))
        elif step.kind == "execute":
            if for_votes >= quorum and not executed:
                ledger.add(quote, proposal_value)
                executed = True
                results.append(StepResult(
                    "execute", f"proposal passed, gained {proposal_value} {quote}"))
            else:
                results.append(StepResult(
                    "execute", f"proposal failed ({for_votes} < {quorum})"))
        elif step.kind == "repay":
            amount = int(step.params.get("amount", 0))
            balances["attacker"] = balances.get("attacker", 0) - amount
            results.append(StepResult("repay", f"repaid {amount} {quote}"))
        else:
            results.append(StepResult(step.kind, "not modelled by governance",
                                      note="unmodelled step"))
            ledger.unpriced.add(f"step:{step.kind}")


def _univ4(scenario: Scenario, ledger: _Ledger, results: list[StepResult]) -> None:
    """A singleton AMM whose hook is called with full pool authority.

    In the vulnerable pool the hook registered at pool creation is never checked,
    so the attacker registers a pool with their own hook and drains the shared
    pool manager's reserves through it. The guarded pool requires a trusted hook
    (``hook_trusted``) before a hook action may move value, so the same drain is
    refused. The drain is the attacker's gain; no market move is required.
    """
    state = scenario.state
    reserve_x = int(state.get("reserve_x", 0))
    reserve_y = int(state.get("reserve_y", 0))
    asset_x = state.get("asset_x", "x")
    asset_y = state.get("asset_y", "y")
    hook_trusted = bool(state.get("hook_trusted", False))
    guarded = bool(state.get("guarded", False))
    drained = False
    for step in scenario.steps:
        if step.kind == "swap":
            direction = step.params.get("direction", "x->y")
            amount = int(step.params.get("amount", 0))
            asset_in, asset_out = ((asset_x, asset_y) if direction == "x->y"
                                   else (asset_y, asset_x))
            if not ledger.take(asset_in, amount):
                results.append(StepResult("swap", f"attacker lacks {amount} {asset_in}"))
                continue
            pool = Pool(reserve_x, reserve_y, int(state.get("fee_bps", 30)))
            out, pool = _swap(pool, direction, amount)
            reserve_x, reserve_y = pool.reserve_x, pool.reserve_y
            ledger.add(asset_out, out)
            results.append(StepResult("swap", f"{amount} {asset_in} -> {out} {asset_out}"))
        elif step.kind == "hook_drain":
            amount = int(step.params.get("amount", 0))
            if guarded and not hook_trusted:
                results.append(StepResult(
                    "hook_drain", "hook action refused: the hook is not trusted",
                    note="the guarded pool manager validates the hook before it runs"))
                continue
            if amount > reserve_x or drained:
                results.append(StepResult("hook_drain", "nothing left to drain"))
                continue
            reserve_x -= amount
            ledger.add(asset_x, amount)
            drained = True
            results.append(StepResult(
                "hook_drain", f"hook moved {amount} {asset_x} out of the pool",
                note="an untrusted hook runs with the pool manager's authority"))
        else:
            results.append(StepResult(step.kind, "not modelled by univ4",
                                      note="unmodelled step"))
            ledger.unpriced.add(f"step:{step.kind}")
    del scenario


def _intent(scenario: Scenario, ledger: _Ledger, results: list[StepResult]) -> None:
    """An intent/solver market, and the fill that ignores the user's limit.

    A user signs an intent with ``min_out``; the solver may fill it. In the
    vulnerable market the fill is accepted at any ``quote`` the solver names, so
    the solver keeps ``min_out - quote``. The guarded market refuses a fill below
    ``min_out``. The edge is the shortfall the user was promised would not happen.
    """
    state = scenario.state
    min_out = int(state.get("min_out", 0))
    quote = int(state.get("quote", 0))
    fill_amount = int(state.get("fill_amount", 0))
    asset = state.get("asset", "asset")
    quote_asset = state.get("quote_asset", "quote")
    guarded = bool(state.get("guarded", False))
    filled = False
    for step in scenario.steps:
        if step.kind == "fill":
            if filled:
                results.append(StepResult("fill", "intent already filled"))
                continue
            out = int(step.params.get("out", quote))
            if guarded and out < min_out:
                results.append(StepResult(
                    "fill", f"fill refused: {out} < min_out {min_out}",
                    note="a guarded solver market enforces the user's limit"))
                continue
            filled = True
            if not ledger.take(quote_asset, out):
                results.append(StepResult(
                    "fill", f"solver lacks {out} {quote_asset} to pay the user",
                    note="capital is not invented"))
                continue
            ledger.add(asset, fill_amount)
            results.append(StepResult(
                "fill", f"filled at {out} for {fill_amount} {asset}",
                note="the solver keeps the difference between the asset's value "
                     "and the price it paid, which the user's limit was meant to stop"))
        else:
            results.append(StepResult(step.kind, "not modelled by intent",
                                      note="unmodelled step"))
            ledger.unpriced.add(f"step:{step.kind}")
    del scenario


#: State keys a venue cannot run without. A scenario missing one is incomplete.
_REQUIRED_STATE: dict[str, tuple[str, ...]] = {
    "constant_product": ("reserve_x", "reserve_y"),
    "erc4626": (),
    "lending": (),
    "orderbook": ("asks", "bids"),
    "staking": ("reward_rate", "total_staked"),
    "bridge": ("source_locked", "dest_supply"),
    "perp": ("index_price",),
    "governance": ("quorum", "proposal_value"),
    "univ4": ("reserve_x", "reserve_y"),
    "intent": ("min_out", "quote", "fill_amount"),
}

_MODELS: dict[str, Callable[[Scenario, _Ledger, list[StepResult]], None]] = {
    "constant_product": _constant_product,
    "erc4626": _erc4626,
    "lending": _lending,
    "orderbook": _orderbook,
    "staking": _staking,
    "bridge": _bridge,
    "perp": _perp,
    "governance": _governance,
    "univ4": _univ4,
    "intent": _intent,
}


def run_scenario(scenario: Scenario) -> ScenarioResult:
    """Run a declared manipulation scenario and price the attacker's outcome."""
    model = _MODELS.get(scenario.venue)
    if model is None:
        return ScenarioResult(
            venue=scenario.venue, verdict=INCOMPLETE, unit=scenario.unit,
            notes=[f"venue {scenario.venue!r} is not modelled; known: {', '.join(VENUES)}"])
    missing = [key for key in _REQUIRED_STATE.get(scenario.venue, ())
               if key not in scenario.state]
    if missing:
        return ScenarioResult(
            venue=scenario.venue, verdict=INCOMPLETE, unit=scenario.unit,
            notes=[f"state is missing {', '.join(missing)}; a market is not "
                   "invented from nothing"])

    ledger = _Ledger(scenario)
    start = ledger.value()
    results: list[StepResult] = []
    model(scenario, ledger, results)
    end = ledger.value()

    gas = scenario.gas_units * scenario.gas_price_wei
    gross = (end - start) if (start is not None and end is not None) else 0
    bribe = max(gross, 0) * scenario.bribe_bps // 10_000
    net = gross - gas - bribe
    notes: list[str] = []
    if ledger.unpriced:
        notes.append("unpriced: " + ", ".join(sorted(ledger.unpriced)))
        verdict = INCOMPLETE
    elif any(r.note == "unmodelled step" for r in results):
        verdict = INCOMPLETE
    elif net > 0:
        verdict = PROFITABLE
    else:
        verdict = UNPROFITABLE
        if gross > 0:
            notes.append("gross gain does not cover gas and bribe")
    return ScenarioResult(
        venue=scenario.venue,
        verdict=verdict,
        steps=results,
        gross=gross,
        gas=gas,
        bribe=bribe,
        net=net,
        start_value=start or 0,
        end_value=end or 0,
        notes=notes,
        unit=scenario.unit,
    )
