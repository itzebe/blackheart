"""StableSwap-NG pool state machine: swap, liquidity, solvency, attacker search.

A faithful integer model of a Curve StableSwap-NG pool -- ``exchange`` (via
``get_y`` and the dynamic fee), ``add_liquidity``, ``remove_liquidity`` -- plus a
per-coin solvency invariant (the pool must hold at least what the LPs and the
admin are owed) and a bounded search over unprivileged attacker sequences.

This is the engine strength the source certifier cannot supply: the invariant
math is a Newton iteration over an array, far past ``synthesize``'s reach. The
model is exact to the Vyper (integer division, ``A_PRECISION``, the dynamic fee);
a witness here is a model-level witness, never a fork run, and a clean search is
"not found in this model", never "safe".
"""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass
from typing import Optional, Sequence

from .stableswap import A_PRECISION, PRECISION, get_D

FEE_DENOMINATOR = 10**10
ADMIN_FEE = 5_000_000_000  # 50% of the fee


def get_y(i: int, j: int, x: int, xp: Sequence[int], amp: int, D: int) -> int:
    """The new ``xp[j]`` that keeps ``D`` fixed when ``xp[i]`` becomes ``x``."""
    n = len(xp)
    s = 0
    c = D
    ann = amp * n
    for k in range(n):
        if k == i:
            x_k = x
        elif k != j:
            x_k = xp[k]
        else:
            continue
        s += x_k
        c = c * D // (x_k * n)
    c = c * D * A_PRECISION // (ann * n)
    b = s + D * A_PRECISION // ann
    y = D
    for _ in range(255):
        y_prev = y
        y = (y * y + c) // (2 * y + b - D)
        if y > y_prev:
            if y - y_prev <= 1:
                return y
        elif y_prev - y <= 1:
            return y
    raise RuntimeError("get_y did not converge")


def get_y_D(A: int, i: int, xp: Sequence[int], D: int) -> int:
    """``x[i]`` after reducing the invariant from ``xp``'s ``D`` to ``D`` (``get_y_D``)."""
    n = len(xp)
    s = 0
    c = D
    ann = A * n
    for k in range(n):
        if k != i:
            x_k = xp[k]
        else:
            continue
        s += x_k
        c = c * D // (x_k * n)
    c = c * D * A_PRECISION // (ann * n)
    b = s + D * A_PRECISION // ann
    y = D
    for _ in range(255):
        y_prev = y
        y = (y * y + c) // (2 * y + b - D)
        if y > y_prev:
            if y - y_prev <= 1:
                return y
        elif y_prev - y <= 1:
            return y
    raise RuntimeError("get_y_D did not converge")


def dynamic_fee(xpi: int, xpj: int, fee: int, offpeg: int) -> int:
    """``_dynamic_fee``: the off-peg multiplier, or the flat fee when off-peg is off."""
    if offpeg <= FEE_DENOMINATOR:
        return fee
    xps2 = (xpi + xpj) ** 2
    return offpeg * fee // ((offpeg - FEE_DENOMINATOR) * 4 * xpi * xpj // xps2 + FEE_DENOMINATOR)


@dataclass(frozen=True)
class StablePool:
    """A pool snapshot. ``balances`` are the LP effective balances (pricing)."""

    balances: tuple[int, ...]
    actual: tuple[int, ...]
    rates: tuple[int, ...]
    amp: int
    fee: int
    offpeg: int = FEE_DENOMINATOR
    admin_fee: int = ADMIN_FEE
    total_supply: int = 0
    admin: tuple[int, ...] = ()

    def __post_init__(self) -> None:
        if not self.admin:
            object.__setattr__(self, "admin", (0,) * len(self.balances))
        if not (len(self.balances) == len(self.actual) == len(self.rates) == len(self.admin)):
            raise ValueError("pool arrays must be the same length")

    @property
    def n(self) -> int:
        return len(self.balances)

    def xp(self) -> list[int]:
        return [self.rates[k] * self.balances[k] // PRECISION for k in range(self.n)]

    def solvent(self) -> bool:
        """Every coin's real balance covers what the LPs and the admin are owed."""
        return all(self.actual[k] >= self.balances[k] + self.admin[k] for k in range(self.n))

    def _with(self, **changes) -> "StablePool":
        return dataclasses.replace(self, **changes)


def exchange(pool: StablePool, i: int, j: int, dx: int) -> tuple[int, StablePool]:
    """Swap ``dx`` of coin ``i`` for coin ``j``; return ``(dy, pool_after)``."""
    xp = pool.xp()
    d = get_D(xp, pool.amp)
    x = xp[i] + dx * pool.rates[i] // PRECISION
    y = get_y(i, j, x, xp, pool.amp, d)
    dy_scaled = xp[j] - y - 1
    fee = dynamic_fee((xp[i] + x) // 2, (xp[j] + y) // 2, pool.fee, pool.offpeg)
    dy_fee = dy_scaled * fee // FEE_DENOMINATOR
    dy = (dy_scaled - dy_fee) * PRECISION // pool.rates[j]
    admin_gain = dy_fee * pool.admin_fee // FEE_DENOMINATOR * PRECISION // pool.rates[j]
    balances = list(pool.balances)
    actual = list(pool.actual)
    admin = list(pool.admin)
    balances[i] += dx
    actual[i] += dx
    balances[j] -= dy + admin_gain
    admin[j] += admin_gain
    actual[j] -= dy
    return dy, pool._with(balances=tuple(balances), actual=tuple(actual), admin=tuple(admin))


def add_liquidity(pool: StablePool, amounts: Sequence[int]) -> tuple[int, StablePool]:
    """Deposit ``amounts``; return ``(mint, pool_after)`` with the source's fee logic."""
    n = pool.n
    d0 = get_D(pool.xp(), pool.amp)
    balances = [pool.balances[k] + amounts[k] for k in range(n)]
    actual = [pool.actual[k] + amounts[k] for k in range(n)]
    admin = list(pool.admin)
    d1 = get_D([pool.rates[k] * balances[k] // PRECISION for k in range(n)], pool.amp)
    if d1 <= d0:
        raise ValueError("D did not increase")
    if pool.total_supply == 0:
        mint = d1
    else:
        ys = (d0 + d1) // n
        base_fee = pool.fee * n // (4 * (n - 1))
        fees = [0] * n
        for k in range(n):
            ideal = d1 * pool.balances[k] // d0
            difference = abs(ideal - balances[k])
            xs = pool.rates[k] * (pool.balances[k] + balances[k]) // PRECISION
            fee_k = dynamic_fee(xs, ys, base_fee, pool.offpeg)
            fees[k] = fee_k * difference // FEE_DENOMINATOR
            admin[k] += fees[k] * pool.admin_fee // FEE_DENOMINATOR
            balances[k] -= fees[k]
        d1 = get_D([pool.rates[k] * balances[k] // PRECISION for k in range(n)], pool.amp)
        mint = pool.total_supply * (d1 - d0) // d0
    return mint, pool._with(balances=tuple(balances), actual=tuple(actual),
                            admin=tuple(admin), total_supply=pool.total_supply + mint)


def remove_liquidity(pool: StablePool, burn: int) -> tuple[list[int], StablePool]:
    """Burn ``burn`` LP for a pro-rata slice; return ``(amounts, pool_after)``."""
    amounts = [pool.balances[k] * burn // pool.total_supply for k in range(pool.n)]
    balances = [pool.balances[k] - amounts[k] for k in range(pool.n)]
    actual = [pool.actual[k] - amounts[k] for k in range(pool.n)]
    return amounts, pool._with(balances=tuple(balances), actual=tuple(actual),
                               total_supply=pool.total_supply - burn)


def remove_liquidity_one_coin(pool: StablePool, burn: int, i: int) -> tuple[int, StablePool]:
    """Burn ``burn`` LP for a single coin ``i`` (``_calc_withdraw_one_coin``)."""
    n = pool.n
    xp = pool.xp()
    d0 = get_D(xp, pool.amp)
    d1 = d0 - burn * d0 // pool.total_supply
    new_y = get_y_D(pool.amp, i, xp, d1)
    base_fee = pool.fee * n // (4 * (n - 1))
    xp_reduced = list(xp)
    ys = (d0 + d1) // (2 * n)
    for j in range(n):
        xp_j = xp[j]
        if j == i:
            dx_expected = xp_j * d1 // d0 - new_y
            xavg = (xp_j + new_y) // 2
        else:
            dx_expected = xp_j - xp_j * d1 // d0
            xavg = xp_j
        df = dynamic_fee(xavg, ys, base_fee, pool.offpeg)
        xp_reduced[j] = xp_j - df * dx_expected // FEE_DENOMINATOR
    dy_scaled = xp_reduced[i] - get_y_D(pool.amp, i, xp_reduced, d1)
    dy_0 = (xp[i] - new_y) * PRECISION // pool.rates[i]          # without fees
    dy = (dy_scaled - 1) * PRECISION // pool.rates[i]            # with fees
    fee = dy_0 - dy
    admin_share = fee * pool.admin_fee // FEE_DENOMINATOR
    balances = list(pool.balances)
    actual = list(pool.actual)
    admin = list(pool.admin)
    balances[i] -= dy + admin_share
    actual[i] -= dy
    admin[i] += admin_share
    return dy, pool._with(balances=tuple(balances), actual=tuple(actual),
                          admin=tuple(admin), total_supply=pool.total_supply - burn)


def remove_liquidity_imbalance(pool: StablePool, amounts: Sequence[int],
                               max_burn: int) -> tuple[int, StablePool]:
    """Withdraw ``amounts`` of each coin; return ``(burn, pool_after)`` with the imbalance fee."""
    n = pool.n
    d0 = get_D(pool.xp(), pool.amp)
    new_balances = [pool.balances[k] - amounts[k] for k in range(n)]
    if any(b < 0 for b in new_balances):
        raise ValueError("withdraw exceeds balance")
    actual = [pool.actual[k] - amounts[k] for k in range(n)]
    d1 = get_D([pool.rates[k] * new_balances[k] // PRECISION for k in range(n)], pool.amp)
    base_fee = pool.fee * n // (4 * (n - 1))
    ys = (d0 + d1) // n
    admin = list(pool.admin)
    for k in range(n):
        ideal = d1 * pool.balances[k] // d0
        difference = abs(ideal - new_balances[k])
        xs = pool.rates[k] * (pool.balances[k] + new_balances[k]) // PRECISION
        fees_k = dynamic_fee(xs, ys, base_fee, pool.offpeg) * difference // FEE_DENOMINATOR
        admin[k] += fees_k * pool.admin_fee // FEE_DENOMINATOR
        new_balances[k] -= fees_k
    d1 = get_D([pool.rates[k] * new_balances[k] // PRECISION for k in range(n)], pool.amp)
    burn = (d0 - d1) * pool.total_supply // d0 + 1
    if burn <= 1:
        raise ValueError("zero tokens burned")
    if burn > max_burn:
        raise ValueError("Slippage screwed you")
    return burn, pool._with(balances=tuple(new_balances), actual=tuple(actual),
                            admin=tuple(admin), total_supply=pool.total_supply - burn)


def donate(pool: StablePool, coin: int, amount: int) -> StablePool:
    """Send ``amount`` of ``coin`` to the pool without minting LP (a bare transfer)."""
    actual = list(pool.actual)
    actual[coin] += amount
    return pool._with(actual=tuple(actual))


def get_virtual_price(pool: StablePool) -> int:
    """The base LP token's virtual price: ``D * PRECISION / total_supply``."""
    if pool.total_supply == 0:
        return PRECISION
    return get_D(pool.xp(), pool.amp) * PRECISION // pool.total_supply


def exchange_underlying(meta: StablePool, base: StablePool, i: int, j: int,
                        dx: int) -> tuple[int, StablePool, StablePool]:
    """Swap underlying ``i`` -> ``j`` across the base and meta pools.

    Underlying indices: ``0..n_base-1`` are the base coins; ``n_base + k`` is the
    meta coin at index ``k + 1`` (the meta pool's coin 0 is the base LP token).
    The meta pool's base-LP rate is refreshed from the base pool's virtual price
    at the start, exactly as ``_stored_rates`` does.
    """
    n_base = base.n
    rates = list(meta.rates)
    rates[0] = get_virtual_price(base)
    meta = meta._with(rates=tuple(rates))

    def meta_coin(k: int) -> int:
        return k - n_base + 1

    if i < n_base and j < n_base:                     # base coin -> base coin
        amounts = [0] * n_base
        amounts[i] = dx
        lp, base2 = add_liquidity(base, amounts)
        dy, base3 = remove_liquidity_one_coin(base2, lp, j)
        return dy, meta, base3
    if i < n_base:                                    # base coin -> meta coin
        amounts = [0] * n_base
        amounts[i] = dx
        lp, base2 = add_liquidity(base, amounts)
        dy, meta2 = exchange(meta, 0, meta_coin(j), lp)
        return dy, meta2, base2
    if j < n_base:                                    # meta coin -> base coin
        lp, meta2 = exchange(meta, meta_coin(i), 0, dx)
        dy, base2 = remove_liquidity_one_coin(base, lp, j)
        return dy, meta2, base2
    dy, meta2 = exchange(meta, meta_coin(i), meta_coin(j), dx)   # meta coin -> meta coin
    return dy, meta2, base


def _value(pool: StablePool, amounts: Sequence[int]) -> int:
    return sum(amounts[k] * pool.rates[k] // PRECISION for k in range(pool.n))


@dataclass(frozen=True)
class AttackResult:
    """The best attacker outcome found, in value units (rates applied)."""

    scenario: str
    profit: int
    solvent: bool

    @property
    def is_witness(self) -> bool:
        return self.profit > 0


def round_trip(pool: StablePool, i: int, j: int, dx: int) -> AttackResult:
    """Swap i->j then j->i; a fair pool loses the fees, so profit must be <= 0."""
    try:
        dy, after = exchange(pool, i, j, dx)
        back, after = exchange(after, j, i, dy)
    except (RuntimeError, ValueError):
        return AttackResult("round-trip (non-convergent)", 0, pool.solvent())
    return AttackResult("round-trip", back - dx, after.solvent())


def sandwich(pool: StablePool, i: int, j: int, front: int, victim: int) -> AttackResult:
    """Front-run a victim swap, then unwind; the attacker's profit is the victim's loss."""
    try:
        dy1, after = exchange(pool, i, j, front)      # attacker buys j
        _, after = exchange(after, i, j, victim)       # victim buys j at a worse price
        out, after = exchange(after, j, i, dy1)        # attacker unwinds its j
    except (RuntimeError, ValueError):
        return AttackResult("sandwich (non-convergent)", 0, pool.solvent())
    return AttackResult("sandwich", out - front, after.solvent())


def search(pool: StablePool, sizes: Optional[Sequence[int]] = None) -> list[AttackResult]:
    """Run every modelled attacker scenario across swap sizes; return them all."""
    if sizes is None:
        sizes = [pool.balances[0] // 100, pool.balances[0] // 10, pool.balances[0]]
    results: list[AttackResult] = []
    n = pool.n
    for i in range(n):
        for j in range(n):
            if i == j:
                continue
            for dx in sizes:
                if dx > 0:
                    results.append(round_trip(pool, i, j, dx))
                    results.append(sandwich(pool, i, j, dx, dx))
    return results


def best(results: Sequence[AttackResult]) -> AttackResult:
    return max(results, key=lambda r: r.profit)
