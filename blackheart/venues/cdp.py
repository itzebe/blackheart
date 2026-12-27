"""Curve Stablecoin CDP: liquidation discount, fraction and health math (exact).

A faithful integer model of the controller's liquidation accounting:
``_get_f_remove`` (the fraction of collateral removed for a given debt fraction),
the ``_health`` formula, the rounded-up debt split in ``liquidate``, and the
liquidator split. These are where a rounding or fraction bug would let a
liquidator take more than the discount allows.

The single-band band valuation (``p_oracle_up``, ``get_y0``, ``get_xy_up`` ->
``get_x_down``/``get_y_up``) and the multi-band ``AMM.withdraw`` are modelled, so
a CDP position's collateral value and its withdrawal are faithful. The EMA price
limiter ``limit_p_o`` (and its dynamic fee) is **not** modelled -- that is the
remaining gap. A clean result here means "the modelled CDP paths are consistent",
never "the CDP is safe".
"""

from __future__ import annotations

from dataclasses import dataclass
from math import isqrt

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


def p_oracle_up(n: int, base_price: int, A: int) -> int:
    """``p_oracle_up(n) = base_price * ((A-1)/A)**n`` -- exact rational, no ``exp``.

    The Vyper computes this as ``base_price * exp(-n * ln(A/(A-1)))``; the exact
    rational power is the same quantity without the ``wad_exp`` approximation.
    """
    if n >= 0:
        return base_price * (A - 1) ** n // A ** n
    return base_price * A ** (-n) // (A - 1) ** (-n)


def get_y0(x: int, y: int, p_o: int, p_o_up: int, A: int) -> int:
    """``_get_y0``: the band's collateral when it has no borrowed at ``p_o == p_o_up``."""
    am1 = A - 1
    b = 0
    if x:
        b = p_o_up * am1 * x // p_o
    if y:
        b += (A * p_o ** 2 // p_o_up * y) // WAD
    if x > 0 and y > 0:
        d = b ** 2 + (4 * A * p_o * y // WAD) * x
        return (b + isqrt(d)) * WAD // (2 * A * p_o)
    return b * WAD // (A * p_o)


def _get_xy_up(x: int, y: int, p_o: int, p_o_up: int, A: int, use_y: bool) -> int:
    """One band's ``get_xy_up``: value after an adiabatic trade to ``p_o`` (in-band) or an edge."""
    am1 = A - 1
    p_o_down = p_o_up * am1 // A
    if x == 0 and y == 0:
        return 0
    if p_o > p_o_up:  # all to y at constant p_o, then to the target currency
        p_current_mid = p_o ** 2 // p_o_down * p_o // p_o_up
        y_equiv = y if y else x * WAD // p_current_mid
        if use_y:
            return y_equiv
        return y_equiv * p_o_up // isqrt(A * WAD * WAD // am1)
    if p_o < p_o_down:  # all to x at constant p_o, then to the target currency
        p_current_mid = p_o ** 2 // p_o_down * p_o // p_o_up
        x_equiv = x if x else y * p_current_mid // WAD
        if use_y:
            return x_equiv * isqrt(A * WAD * WAD // am1) // p_o_up
        return x_equiv
    y0 = get_y0(x, y, p_o, p_o_up, A)
    f = (A * y0 * p_o // p_o_up) * p_o // WAD
    g = am1 * y0 * p_o_up // p_o
    inv = (f + x) * (g + y)
    y_o = A * y0 * (p_o - p_o_down) // p_o
    x_o = inv // (g + y_o) - f
    if use_y:
        return y_o + x_o * WAD // isqrt(p_o_up * p_o)
    return x_o + y_o * isqrt(p_o_down * p_o) // WAD


def get_x_down(x: int, y: int, p_o: int, p_o_up: int, A: int) -> int:
    """Single-band ``get_x_down``: borrowed value traded adiabatically down."""
    return _get_xy_up(x, y, p_o, p_o_up, A, False)


def get_y_up(x: int, y: int, p_o: int, p_o_up: int, A: int) -> int:
    """Single-band ``get_y_up``: collateral value traded adiabatically up."""
    return _get_xy_up(x, y, p_o, p_o_up, A, True)


def health_from_band(x: int, y: int, p_o: int, p_o_up: int, A: int, debt: int,
                     discount: int) -> int:
    """``_health`` driven by the single-band collateral valuation."""
    return health(get_x_down(x, y, p_o, p_o_up, A), debt, discount)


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


DEAD_SHARES = 1000


@dataclass
class Band:
    """One AMM band's state: borrowed ``x``, collateral ``y``, and total LP shares."""

    x: int
    y: int
    total_shares: int


@dataclass
class CDPPool:
    """The AMM band state a CDP position lives in, and ``AMM.withdraw`` over it.

    ``bands`` and ``user_shares`` are keyed by band number. ``withdraw`` mutates
    them exactly as the Vyper does: per band, remove ``frac * user_share`` and pay
    out ``(x+1)*ds / (total_shares + DEAD_SHARES)`` -- floored, so the user never
    receives more than their proportional slice.
    """

    bands: dict[int, Band]
    user_shares: dict[int, int]
    min_band: int
    max_band: int
    base_price: int = 0
    active_band: int = 0
    dead_shares: int = DEAD_SHARES
    borrowed_precision: int = 1
    collateral_precision: int = 1

    def withdraw(self, frac: int) -> tuple[int, int]:
        """``AMM.withdraw``: burn ``frac`` of the position; return ``(borrowed, collateral)``."""
        if frac > WAD:
            raise ValueError("frac > 100%")
        ns0 = min(self.user_shares)
        ns1 = max(self.user_shares)
        if self.user_shares[ns0] <= 0:
            raise ValueError("no deposits")
        total_x = 0
        total_y = 0
        min_band = self.min_band
        old_max_band = self.max_band
        max_band = ns0 - 1
        n = ns0
        while True:
            band = self.bands[n]
            x, y = band.x, band.y
            ds = frac * self.user_shares[n] // WAD
            self.user_shares[n] -= ds
            old_total = band.total_shares
            new_shares = old_total - ds
            band.total_shares = new_shares
            s = old_total + self.dead_shares
            dx = (x + 1) * ds // s
            dy = (y + 1) * ds // s
            x -= dx
            y -= dy
            if new_shares == 0:
                x = 0
                y = 0
            if n == min_band and x == 0 and y == 0:
                min_band += 1
            if x > 0 or y > 0:
                max_band = n
            band.x = x
            band.y = y
            total_x += dx
            total_y += dy
            if n == ns1:
                break
            n += 1
        self.min_band = min_band
        if old_max_band <= ns1:
            self.max_band = max_band
        return total_x // self.borrowed_precision, total_y // self.collateral_precision


PREV_P_O_DELAY = 2 * 60
MAX_P_O_CHG = 12500 * 10**14  # ~2**(1/3): max relative change so the fee stays < 50%


def limit_p_o(p: int, old_p_o: int, old_dfee: int, dt_since_prev: int,
              prev_p_o_delay: int = PREV_P_O_DELAY,
              max_p_o_chg: int = MAX_P_O_CHG) -> tuple[int, int]:
    """``limit_p_o``: clamp the oracle price move and derive the dynamic fee.

    Returns ``(limited_price, fee)``. A move faster than ``max_p_o_chg`` over
    ``prev_p_o_delay`` is clamped; the fee ``1 - ratio**3`` is kept below 100%.
    """
    p_new = p
    dt = prev_p_o_delay - min(prev_p_o_delay, dt_since_prev)
    ratio = 0
    if dt > 0:
        if p > old_p_o:
            ratio = old_p_o * WAD // p
            if ratio < 10**36 // max_p_o_chg:
                p_new = old_p_o * max_p_o_chg // WAD
                ratio = 10**36 // max_p_o_chg
        else:
            ratio = p * WAD // old_p_o
            if ratio < 10**36 // max_p_o_chg:
                p_new = old_p_o * WAD // max_p_o_chg
                ratio = 10**36 // max_p_o_chg
        ratio = min(((WAD + old_dfee - ratio ** 3 // 10**36) * dt) // prev_p_o_delay,
                    WAD - 1)
    return p_new, ratio


def get_dynamic_fee(p_o: int, p_o_up: int, A: int) -> int:
    """``get_dynamic_fee``: a quarter of the distance from p_o to the band edge, 0 in-band."""
    am1 = A - 1
    p_c_d = p_o ** 2 // p_o_up * p_o // p_o_up
    p_c_u = p_c_d * A // am1 * A // am1
    if p_o < p_c_d:
        return (p_c_d - p_o) * (WAD // 4) // p_c_d
    if p_o > p_c_u:
        return (p_o - p_c_u) * (WAD // 4) // p_o
    return 0


def get_xy_up_pool(pool: CDPPool, p_o: int, A: int, use_y: bool) -> int:
    """``get_xy_up`` over the user's whole position: per-band value weighted by the user's share.

    Mirrors the Vyper loop: each band's value is weighted by ``user_share /
    (total_shares + DEAD_SHARES)``, the active-band split gives collateral above
    and borrowed below the active band, and the per-band ``p_o_up`` steps down by
    ``(A-1)/A``. A band the user does not hold contributes nothing.
    """
    ns = sorted(pool.user_shares)
    if not ns or pool.user_shares[ns[0]] <= 0:
        return 0
    if pool.base_price <= 0:
        raise ValueError("base_price required for a pool valuation")
    p_o_down = p_oracle_up(ns[0], pool.base_price, A)
    total = 0
    for n in range(ns[0], ns[-1] + 1):
        p_o_up = p_o_down
        p_o_down = p_o_up * (A - 1) // A
        band = pool.bands[n]
        x = band.x if n <= pool.active_band else 0
        y = band.y if n >= pool.active_band else 0
        if x == 0 and y == 0:
            continue
        total_share = band.total_shares
        user_share = pool.user_shares[n]
        if total_share == 0 or user_share == 0:
            continue
        total_share += pool.dead_shares
        total += _get_xy_up(x, y, p_o, p_o_up, A, use_y) * user_share // total_share
    return total


def health_pool(pool: CDPPool, p_o: int, A: int, debt: int, discount: int) -> int:
    """``_health`` driven by the multi-band ``get_x_down``."""
    return health(get_xy_up_pool(pool, p_o, A, False), debt, discount)
