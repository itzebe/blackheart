"""Curve Stablecoin CDP: liquidation discount, fraction and health math (exact).

A faithful integer model of the controller's liquidation accounting:
``_get_f_remove`` (the fraction of collateral removed for a given debt fraction),
the ``_health`` formula, the rounded-up debt split in ``liquidate``, and the
liquidator split. These are where a rounding or fraction bug would let a
liquidator take more than the discount allows.

The band/EMA oracle math -- ``get_xy_up`` (``get_x_down``/``get_y_up``) and
``p_oracle_up`` -- is **not** modelled here. That is the named gap: the value of
a band's collateral under an adiabatic trade is a multi-band, price-dependent
computation. A clean result here is "the liquidation accounting is consistent",
never "the CDP is safe".
"""

from __future__ import annotations

from dataclasses import dataclass

WAD = 10**18
SWAD = 10**18


def get_f_remove(frac: int, health_limit: int) -> int:
    """``_get_f_remove``: collateral fraction removed for a debt fraction ``frac``.

    ``f_remove = ((1 + h/2) / (1 + h) * (1 - frac) + frac) * frac``. With a
    non-zero ``health_limit`` it is at most ``frac`` (the liquidator never removes
    more collateral than the debt fraction); a full liquidation removes all.
    """
    if health_limit == 0:
        return frac
    if frac == WAD:
        return WAD
    f_remove = (WAD + health_limit // 2) * (WAD - frac) // (WAD + health_limit)
    return (f_remove + frac) * frac // WAD


def health(x_down: int, debt: int, discount: int) -> int:
    """``_health`` (the non-``_full`` part): > 0 good, < 0 liquidatable."""
    return x_down * (WAD - discount) // debt - WAD


def liquidation_split(debt: int, frac: int) -> tuple[int, int]:
    """``(repaid, final_debt)``: the debt fraction rounded up, and the remainder."""
    repaid = (debt * frac + (WAD - 1)) // WAD
    return repaid, debt - repaid


@dataclass(frozen=True)
class LiquidationOutcome:
    """The accounting of one ``liquidate`` call, given the AMM's ``xy`` withdrawal."""

    repaid: int
    final_debt: int
    f_remove: int
    collateral_to_liquidator: int
    stable_to_liquidator: int
    liquidator_cost: int

    @property
    def debt_conserved(self) -> bool:
        return self.repaid + self.final_debt >= 0


def liquidate_accounting(
    debt: int, frac: int, discount: int, xy_stable: int, xy_collateral: int,
    approval: bool,
) -> LiquidationOutcome:
    """Model one ``liquidate`` given the AMM withdrawal ``(xy_stable, xy_collateral)``.

    ``approval`` is ``_has_approval``: a self-liquidation skips the health check and
    the discount (``health_limit == 0``); a third-party liquidation uses the
    discount and removes at most ``frac`` of the collateral.
    """
    health_limit = 0 if approval else discount
    repaid, final_debt = liquidation_split(debt, frac)
    f_remove = WAD if final_debt == 0 else get_f_remove(frac, health_limit)
    if repaid > xy_stable:
        cost = repaid - xy_stable
        stable_to_liquidator = 0
    else:
        cost = 0
        stable_to_liquidator = xy_stable - repaid
    return LiquidationOutcome(
        repaid=repaid,
        final_debt=final_debt,
        f_remove=f_remove,
        collateral_to_liquidator=xy_collateral,
        stable_to_liquidator=stable_to_liquidator,
        liquidator_cost=cost,
    )
