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
