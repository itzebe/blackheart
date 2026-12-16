"""Price a *declared* financial model: the Excel-sheet test.

The point of the financial-model class is that the arithmetic is the attack
surface. So this module takes the arithmetic as input -- the rates, the pool, the
claim, the collateral -- and answers one question:

> How much can an ordinary participant extract **with the external market price
> held constant**, and who absorbs it?

Two models are priced:

  * ``dual-valuation`` -- the protocol pays for an asset at ``pay_rate`` and books
    it at ``book_rate``. Every round trip of capital ``x`` returns
    ``x * (book_rate / pay_rate)``, so the extraction is a constant of the model,
    not a market event.
  * ``liquidation-feedback`` -- a liquidation sells the seized collateral into the
    pool that prices it. The attacker sells until the borrower is under water at
    the pool's price, liquidates, and the LP is marked at a constant oracle price
    that never moved.

A model that prices to zero is ``NOT_PROFITABLE`` -- which is a statement about
the declared numbers, not about a deployment. A model missing a number is
``INCOMPLETE``, never assumed.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping

SCALE = 1000

#: The models ``stress`` can price.
FINANCIAL_MODELS: tuple[str, ...] = ("dual-valuation", "liquidation-feedback")


@dataclass(frozen=True)
class StressResult:
    """The priced extraction from one declared financial model."""

    model: str
    verdict: str                        # MODEL_PRICED / NOT_PROFITABLE / INCOMPLETE
    extraction: float = 0.0             # the attacker's gain, in the asset
    extraction_bps: int = 0             # gain per unit of capital, basis points
    absorbed_by: str = ""
    market_move_required: str = "0"
    code_bug_required: bool = False
    loops: int = 1
    detail: tuple[str, ...] = ()
    limits: tuple[str, ...] = ()
    missing: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "model": self.model,
            "verdict": self.verdict,
            "extraction": round(self.extraction, 6),
            "extraction_bps": self.extraction_bps,
            "absorbed_by": self.absorbed_by,
            "market_move_required": self.market_move_required,
            "code_bug_required": self.code_bug_required,
            "loops": self.loops,
            "detail": list(self.detail),
            "limits": list(self.limits),
            "missing": list(self.missing),
        }

    def render(self) -> str:
        lines = [f"{self.model}: {self.verdict}"]
        if self.verdict == "INCOMPLETE":
            lines.append(f"  missing: {', '.join(self.missing)}")
        else:
            lines.append(f"  extraction: {self.extraction:,.6f} "
                         f"({self.extraction_bps} bps per unit of capital, "
                         f"{self.loops} loop(s))")
            lines.append(f"  absorbed by: {self.absorbed_by}")
            lines.append(f"  market move required: {self.market_move_required}")
            lines.append(f"  code bug required: {'yes' if self.code_bug_required else 'no'}")
        lines.extend(f"  {item}" for item in self.detail)
        lines.extend(f"  limit: {item}" for item in self.limits)
        return "\n".join(lines)


def _num(spec: Mapping[str, Any], key: str) -> float | None:
    value = spec.get(key)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


def _rate(spec: Mapping[str, Any], key: str) -> float | None:
    """A rate declared either as a fraction (0.87) or parts per thousand (870)."""
    value = _num(spec, key)
    if value is None:
        return None
    return value / SCALE if value > 10 else value


def stress_model(spec: Mapping[str, Any]) -> StressResult:
    """Price one declared financial model. ``spec['model']`` selects the calculator."""
    model = str(spec.get("model") or "").strip()
    if model == "dual-valuation":
        return _stress_dual_valuation(spec)
    if model == "liquidation-feedback":
        return _stress_liquidation_feedback(spec)
    return StressResult(
        model=model or "<unnamed>", verdict="INCOMPLETE",
        missing=("model",),
        limits=("declare ``model`` as one of: " + ", ".join(FINANCIAL_MODELS),),
    )


# --------------------------------------------------------------------------- #
# dual valuation
# --------------------------------------------------------------------------- #

def _stress_dual_valuation(spec: Mapping[str, Any]) -> StressResult:
    pay = _rate(spec, "pay_rate")
    book = _rate(spec, "book_rate")
    capital = _num(spec, "capital")
    missing = [name for name, value in
               (("pay_rate", pay), ("book_rate", book), ("capital", capital))
               if value is None]
    if missing:
        return StressResult(model="dual-valuation", verdict="INCOMPLETE",
                            missing=tuple(missing))
    loops = int(_num(spec, "loops") or 1)
    pool = _num(spec, "pool_size")
    if pay <= 0 or book <= 0 or capital <= 0:
        return StressResult(model="dual-valuation", verdict="NOT_PROFITABLE",
                            detail=("a non-positive rate or capital is not a model",))
    ratio = book / pay
    per_loop = capital * (ratio - 1.0)
    extraction = per_loop * loops
    detail = [
        f"each loop deposits {capital:,.2f} at the book valuation and redeems it at "
        f"the pay valuation, returning {capital * ratio:,.2f}",
        f"the gain per loop is {per_loop:,.2f}; {loops} loop(s) extract {extraction:,.2f}",
    ]
    limits = [
        "bounded by the pool's holdings: a pool that cannot pay reverts, so the "
        "extraction stops at its liquid balance",
        "bounded by any deposit cap, cooldown or fee the protocol applies",
    ]
    if pool is not None and extraction > pool:
        detail.append(f"the pool holds {pool:,.2f}, so the extraction is capped there")
        extraction = pool
    verdict = "MODEL_PRICED" if extraction > 0 else "NOT_PROFITABLE"
    return StressResult(
        model="dual-valuation", verdict=verdict, extraction=extraction,
        extraction_bps=int(round((ratio - 1.0) * 10_000)), loops=loops,
        absorbed_by=("the holders already in the pool: its holdings fall by the "
                     "extraction while its book value per share is unchanged"),
        market_move_required="0 (the discrepancy is a constant of the model)",
        code_bug_required=False, detail=tuple(detail), limits=tuple(limits),
    )


# --------------------------------------------------------------------------- #
# liquidation feedback
# --------------------------------------------------------------------------- #

def _pool_out(amount: float, reserve_in: float, reserve_out: float,
              fee_bps: float) -> float:
    net = amount * (1.0 - fee_bps / 10_000.0)
    if reserve_in + net <= 0:
        return 0.0
    return reserve_out * net / (reserve_in + net)


def _stress_liquidation_feedback(spec: Mapping[str, Any]) -> StressResult:
    pool_base = _num(spec, "pool_base")
    pool_quote = _num(spec, "pool_quote")
    collateral = _num(spec, "collateral")
    debt = _num(spec, "debt")
    ltv = _rate(spec, "ltv")
    oracle = _rate(spec, "oracle_price")
    sell = _num(spec, "sell")
    missing = [name for name, value in
               (("pool_base", pool_base), ("pool_quote", pool_quote),
                ("collateral", collateral), ("debt", debt), ("ltv", ltv),
                ("oracle_price", oracle), ("sell", sell))
               if value is None]
    if missing:
        return StressResult(model="liquidation-feedback", verdict="INCOMPLETE",
                            missing=tuple(missing))
    fee = _num(spec, "fee_bps") or 0.0
    if min(pool_base, pool_quote, collateral, debt, sell) <= 0 or ltv <= 0 or oracle <= 0:
        return StressResult(model="liquidation-feedback", verdict="NOT_PROFITABLE",
                            detail=("a non-positive reserve, position or price is not a model",))

    # 1. The attacker sells into the pool, which is the only price the market reads.
    price_before = pool_quote / pool_base
    quote_out = _pool_out(sell, pool_base, pool_quote, fee)
    base_after = pool_base + sell
    quote_after = pool_quote - quote_out
    price_after = quote_after / base_after
    value_at_pool = collateral * price_after
    value_at_oracle = collateral * oracle
    liquidatable_at_pool = value_at_pool < debt * ltv
    liquidatable_at_oracle = value_at_oracle < debt * ltv
    detail = [
        f"the pool prices the collateral at {price_before:,.4f}; selling {sell:,.2f} "
        f"moves it to {price_after:,.4f}",
        f"the position is worth {value_at_pool:,.2f} at the pool's price and "
        f"{value_at_oracle:,.2f} at the external price",
    ]
    if not liquidatable_at_pool:
        return StressResult(
            model="liquidation-feedback", verdict="NOT_PROFITABLE",
            detail=tuple(detail + ["the position is not liquidatable at either price, "
                                   "so the mechanism has nothing to seize"]),
            market_move_required="0", code_bug_required=False,
            absorbed_by="nobody: no liquidation is reachable",
        )
    if liquidatable_at_oracle:
        detail.append("the position is also under water at the external price, so the "
                      "liquidation is not caused by the mechanism")
        return StressResult(
            model="liquidation-feedback", verdict="NOT_PROFITABLE", detail=tuple(detail),
            absorbed_by="the borrower, on a real price move: not this class",
            market_move_required="0", code_bug_required=False,
        )

    # 2. The liquidation executes the collateral into the same pool.
    lp_before = pool_base * oracle + pool_quote
    proceeds = _pool_out(collateral, base_after, quote_after, fee)
    final_base = base_after + collateral
    final_quote = quote_after - proceeds
    lp_after = final_base * oracle + final_quote
    # The borrower's loss: the collateral is worth ``value_at_oracle`` at the
    # external price and is sold for ``proceeds`` into the pool the mechanism
    # moved. That shortfall is the impact -- not the liquidator's surplus, which
    # the protocol's own bonus terms can legitimately set to zero.
    shortfall = max(0.0, value_at_oracle - proceeds)
    detail.append(f"the liquidation sells the collateral into the same pool for "
                  f"{proceeds:,.2f}, so collateral worth {value_at_oracle:,.2f} at the "
                  f"external price realises {proceeds:,.2f}")
    detail.append(f"the price every LP is marked against moves from {price_before:,.4f} "
                  f"to {final_quote / final_base:,.4f}, and the LP claim marked at the "
                  f"constant external price moves from {lp_before:,.2f} to {lp_after:,.2f}")
    return StressResult(
        model="liquidation-feedback",
        verdict="MODEL_PRICED" if shortfall > 0 else "NOT_PROFITABLE",
        extraction=shortfall,
        extraction_bps=int(round(10_000 * shortfall / max(value_at_oracle, 1.0))),
        absorbed_by=("the borrower, whose position is solvent at the external price "
                     "and is liquidated on a price the mechanism created; every LP is "
                     "marked against a price the mechanism moved"),
        market_move_required="0 (the mechanism moves the price itself)",
        code_bug_required=False, detail=tuple(detail),
        limits=("the model is one pool and one borrower; a venue with several pools, "
                "a TWAP or an external auction needs its own reading",),
    )
