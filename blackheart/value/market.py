"""Live economic and ordering models for a priced sequence.

The universal value engine says how much an actor gained. This module asks the
next question: would that gain survive the market and the ordering?

* a constant-product pool, with fees and integer arithmetic;
* a sandwich simulation that measures attacker profit and victim loss instead
  of assuming either;
* gas and builder-bribe costs, so ``net`` is not ``gross``;
* a liquidation-bonus model, the common case where the gross is positive.

A negative result is a result: an unprofitable sandwich is reported as
unprofitable, never rounded up to a finding.
"""

from __future__ import annotations

from dataclasses import dataclass

BPS = 10_000


@dataclass
class ConstantProductPool:
    reserve_in: int
    reserve_out: int
    fee_bps: int = 30

    def amount_out(self, amount_in: int) -> int:
        if amount_in <= 0 or self.reserve_in <= 0 or self.reserve_out <= 0:
            return 0
        effective = amount_in * (BPS - self.fee_bps)
        return (effective * self.reserve_out) // (
            self.reserve_in * BPS + effective)

    def spot_price(self) -> float:
        return self.reserve_out / self.reserve_in if self.reserve_in else 0.0

    def swap_in(self, amount_in: int) -> int:
        out = self.amount_out(amount_in)
        self.reserve_in += amount_in
        self.reserve_out -= out
        return out

    def swap_out(self, amount_out: int) -> int:
        """Sell ``amount_out`` of the output token back into the pool."""
        if amount_out <= 0 or self.reserve_out <= 0:
            return 0
        effective = amount_out * (BPS - self.fee_bps)
        amount_in = (effective * self.reserve_in) // (
            self.reserve_out * BPS + effective)
        self.reserve_out += amount_out
        self.reserve_in -= amount_in
        return amount_in


@dataclass
class SandwichResult:
    attacker_spent: int
    attacker_received: int
    victim_out_without_frontrun: int
    victim_out_with_frontrun: int
    gross_profit: int
    victim_loss: int

    @property
    def profitable(self) -> bool:
        return self.gross_profit > 0

    def to_dict(self) -> dict:
        return {
            "attacker_spent": self.attacker_spent,
            "attacker_received": self.attacker_received,
            "victim_out_without_frontrun": self.victim_out_without_frontrun,
            "victim_out_with_frontrun": self.victim_out_with_frontrun,
            "gross_profit": self.gross_profit,
            "victim_loss": self.victim_loss,
            "profitable": self.profitable,
        }


def simulate_sandwich(pool: ConstantProductPool, *,
                      victim_amount_in: int, attacker_amount_in: int) -> SandwichResult:
    """Front-run, let the victim swap, then back-run; measure both sides."""
    baseline = ConstantProductPool(pool.reserve_in, pool.reserve_out, pool.fee_bps)
    victim_without = baseline.amount_out(victim_amount_in)

    work = ConstantProductPool(pool.reserve_in, pool.reserve_out, pool.fee_bps)
    bought = work.swap_in(attacker_amount_in)
    victim_with = work.amount_out(victim_amount_in)
    work.swap_in(victim_amount_in)
    received = work.swap_out(bought)
    return SandwichResult(
        attacker_spent=attacker_amount_in,
        attacker_received=received,
        victim_out_without_frontrun=victim_without,
        victim_out_with_frontrun=victim_with,
        gross_profit=received - attacker_amount_in,
        victim_loss=max(0, victim_without - victim_with),
    )


@dataclass
class GasCost:
    gas_units: int
    gas_price_wei: int
    native_price_usd: float = 0.0

    @property
    def cost_wei(self) -> int:
        return max(0, self.gas_units) * max(0, self.gas_price_wei)

    @property
    def cost_usd(self) -> float:
        return self.cost_wei / 1e18 * max(0.0, self.native_price_usd)

    def to_dict(self) -> dict:
        return {"gas_units": self.gas_units, "gas_price_wei": self.gas_price_wei,
                "cost_wei": self.cost_wei, "cost_usd": self.cost_usd}


@dataclass
class NetProfit:
    gross_wei: int
    gas_wei: int = 0
    bribe_wei: int = 0

    @property
    def net_wei(self) -> int:
        return self.gross_wei - self.gas_wei - self.bribe_wei

    @property
    def profitable(self) -> bool:
        return self.net_wei > 0

    def to_dict(self) -> dict:
        return {"gross_wei": self.gross_wei, "gas_wei": self.gas_wei,
                "bribe_wei": self.bribe_wei, "net_wei": self.net_wei,
                "profitable": self.profitable}


def bribe_for(gross_wei: int, bribe_bps: int) -> int:
    return max(0, gross_wei) * max(0, bribe_bps) // BPS


@dataclass
class LiquidationEconomics:
    collateral_value_wei: int
    debt_wei: int
    bonus_bps: int = 800
    gas: GasCost | None = None
    bribe_bps: int = 0

    @property
    def gross_wei(self) -> int:
        seized = self.collateral_value_wei * (BPS + self.bonus_bps) // BPS
        return seized - self.debt_wei

    @property
    def net(self) -> NetProfit:
        gas_wei = self.gas.cost_wei if self.gas else 0
        return NetProfit(self.gross_wei, gas_wei, bribe_for(self.gross_wei,
                                                            self.bribe_bps))

    def to_dict(self) -> dict:
        return {"gross_wei": self.gross_wei, "bonus_bps": self.bonus_bps,
                "gas": self.gas.to_dict() if self.gas else None,
                "net": self.net.to_dict()}


@dataclass
class LendingCurve:
    """A kinked-free utilisation curve, in basis points, not a live oracle."""

    total_supply: int
    total_borrow: int
    base_rate_bps: int = 0
    slope_bps: int = 8_000
    reserve_factor_bps: int = 1_000

    @property
    def utilization_bps(self) -> int:
        if self.total_supply <= 0:
            return 0
        return min(BPS, max(0, self.total_borrow) * BPS // self.total_supply)

    @property
    def borrow_rate_bps(self) -> int:
        return self.base_rate_bps + self.slope_bps * self.utilization_bps // BPS

    @property
    def supply_rate_bps(self) -> int:
        return (self.borrow_rate_bps * self.utilization_bps
                * (BPS - self.reserve_factor_bps) // (BPS * BPS))

    def to_dict(self) -> dict:
        return {"utilization_bps": self.utilization_bps,
                "borrow_rate_bps": self.borrow_rate_bps,
                "supply_rate_bps": self.supply_rate_bps}


@dataclass(frozen=True)
class Level:
    price: int
    size: int


@dataclass(frozen=True)
class Fill:
    filled: int
    notional: int

    @property
    def average_price(self) -> float:
        return self.notional / self.filled if self.filled else 0.0


def walk_levels(levels: list[Level], amount: int) -> Fill:
    """Consume price levels in order; an exhausted book fills only what exists."""
    remaining = max(0, amount)
    filled = 0
    notional = 0
    for level in levels:
        take = min(remaining, max(0, level.size))
        filled += take
        notional += take * max(0, level.price)
        remaining -= take
        if remaining == 0:
            break
    return Fill(filled, notional)


@dataclass
class OrderBook:
    """A static order book: asks ascending, bids descending. No matching engine."""

    asks: list[Level]
    bids: list[Level]

    def __post_init__(self) -> None:
        self.asks = sorted(self.asks, key=lambda level: level.price)
        self.bids = sorted(self.bids, key=lambda level: -level.price)

    @staticmethod
    def _consume(levels: list[Level], amount: int) -> Fill:
        remaining = max(0, amount)
        filled = 0
        notional = 0
        for index, level in enumerate(levels):
            take = min(remaining, max(0, level.size))
            levels[index] = Level(level.price, level.size - take)
            filled += take
            notional += take * max(0, level.price)
            remaining -= take
            if remaining == 0:
                break
        return Fill(filled, notional)

    def buy(self, amount: int) -> Fill:
        return self._consume(self.asks, amount)

    def sell(self, amount: int) -> Fill:
        return self._consume(self.bids, amount)

    def copy(self) -> "OrderBook":
        return OrderBook([Level(l.price, l.size) for l in self.asks],
                         [Level(l.price, l.size) for l in self.bids])


@dataclass
class OrderBookSandwich:
    attacker_spent: int
    attacker_received: int
    victim_without: int
    victim_with: int
    gross_profit: int
    victim_loss: int

    @property
    def profitable(self) -> bool:
        return self.gross_profit > 0

    def to_dict(self) -> dict:
        return {"attacker_spent": self.attacker_spent,
                "attacker_received": self.attacker_received,
                "victim_without": self.victim_without,
                "victim_with": self.victim_with,
                "gross_profit": self.gross_profit,
                "victim_loss": self.victim_loss,
                "profitable": self.profitable}


def simulate_orderbook_sandwich(book: OrderBook, *, victim_amount_in: int,
                                attacker_amount_in: int) -> OrderBookSandwich:
    """Buy ahead of the victim, then sell the bought base into the bids."""
    baseline = book.copy()
    victim_without = baseline.buy(victim_amount_in).notional

    work = book.copy()
    bought = work.buy(attacker_amount_in)
    victim_with = work.buy(victim_amount_in).notional
    sold = work.sell(bought.filled)
    return OrderBookSandwich(
        attacker_spent=bought.notional,
        attacker_received=sold.notional,
        victim_without=victim_without,
        victim_with=victim_with,
        gross_profit=sold.notional - bought.notional,
        victim_loss=max(0, victim_with - victim_without),
    )


@dataclass(frozen=True)
class VenueQuote:
    venue: str
    amount_out: int


@dataclass
class VenueChoice:
    venue: str
    amount_out: int
    worst_amount_out: int

    @property
    def improvement(self) -> int:
        return max(0, self.amount_out - self.worst_amount_out)

    def to_dict(self) -> dict:
        return {"venue": self.venue, "amount_out": self.amount_out,
                "worst_amount_out": self.worst_amount_out,
                "improvement": self.improvement}


def best_venue(quotes: list[VenueQuote]) -> VenueChoice | None:
    """Pick the best quoted output; equal quotes keep the first venue."""
    if not quotes:
        return None
    best = max(quotes, key=lambda quote: quote.amount_out)
    worst = min(quotes, key=lambda quote: quote.amount_out)
    return VenueChoice(best.venue, best.amount_out, worst.amount_out)


@dataclass
class BundleAuction:
    """A builder bundle's economics: gas, priority fee and bribe are all costs."""

    gross_wei: int
    gas_wei: int = 0
    priority_fee_wei: int = 0
    builder_bribe_wei: int = 0
    inclusion_probability_bps: int = BPS

    @property
    def net_wei(self) -> int:
        return (self.gross_wei - self.gas_wei - self.priority_fee_wei
                - self.builder_bribe_wei)

    @property
    def expected_wei(self) -> int:
        return self.net_wei * max(0, min(BPS, self.inclusion_probability_bps)) // BPS

    @property
    def profitable(self) -> bool:
        return self.expected_wei > 0

    def to_dict(self) -> dict:
        return {"gross_wei": self.gross_wei, "gas_wei": self.gas_wei,
                "priority_fee_wei": self.priority_fee_wei,
                "builder_bribe_wei": self.builder_bribe_wei,
                "net_wei": self.net_wei, "expected_wei": self.expected_wei,
                "inclusion_probability_bps": self.inclusion_probability_bps,
                "profitable": self.profitable}
