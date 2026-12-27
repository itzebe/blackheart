"""Curve Tricrypto-NG: invariant, solver, swap, dynamic fee and EMA oracle.

Transcribed from ``CurveCryptoMath3Reference.vy`` / ``CurveCryptoMath3.vy`` /
``CurveCryptoViews3.vy`` / ``CurveTricryptoOptimized.vy``. The Vyper ``_cbrt`` is
fixed-point (``floor(cuberoot(x*10**36))``). A converged ``D``, a fee-lossy swap
and a capped EMA mean "the modelled math is consistent", never "the pool is safe".
"""

from __future__ import annotations

import math

A_MULTIPLIER = 10000
N_COINS = 3
WAD = 10**18


def _icbrt(x: int) -> int:
    """Floor of the integer cube root of ``x``."""
    if x < 0:
        raise ValueError("negative cube root")
    if x == 0:
        return 0
    a = 1 << ((x.bit_length() + 2) // 3)
    while True:
        b = (2 * a + x // (a * a)) // 3
        if b >= a:
            return a
        a = b


def _cbrt(x: int) -> int:
    """The Vyper ``_cbrt``: ``floor(cuberoot(x * 10**36))`` (a fixed-point cube root)."""
    return _icbrt(x * 10**36)


def _sort(x: tuple[int, int, int] | list[int]) -> list[int]:
    """Descending sort of a 3-array, exactly as the Vyper ``_sort``."""
    out = list(x)
    if out[0] < out[1]:
        out[0], out[1] = out[1], out[0]
    if out[0] < out[2]:
        out[0], out[2] = out[2], out[0]
    if out[1] < out[2]:
        out[1], out[2] = out[2], out[1]
    return out


def _geometric_mean(x: list[int]) -> int:
    return _cbrt(x[0] * x[1] // WAD * x[2] // WAD)


def newton_D(ANN: int, gamma: int, x_unsorted: tuple[int, int, int] | list[int],
             K0_prev: int = 0) -> int:
    """``newton_D``: the Tricrypto invariant ``D`` for the given balances.

    ``ANN`` is ``A * N**N * A_MULTIPLIER``; ``gamma`` is the pool's gamma. The
    result satisfies the Tricrypto invariant to the source's convergence bound
    (``diff * 10**14 < max(10**16, D)``).
    """
    x = _sort(x_unsorted)
    S = sum(x)

    if K0_prev == 0:
        D = N_COINS * _geometric_mean(x)
    elif S > 10**36:
        D = _cbrt(x[0] * x[1] // 10**36 * x[2] // K0_prev * 27 * 10**12)
    elif S > 10**24:
        D = _cbrt(x[0] * x[1] // 10**24 * x[2] // K0_prev * 27 * 10**6)
    else:
        D = _cbrt(x[0] * x[1] // WAD * x[2] // K0_prev * 27)

    for _ in range(255):
        D_prev = D
        K0 = WAD * x[0] * N_COINS // D * x[1] * N_COINS // D * x[2] * N_COINS // D

        g1k0 = gamma + WAD
        g1k0 = g1k0 - K0 + 1 if g1k0 > K0 else K0 - g1k0 + 1

        mul1 = WAD * D // gamma * g1k0 // gamma * g1k0 * A_MULTIPLIER // ANN
        mul2 = 2 * WAD * N_COINS * K0 // g1k0

        neg_fprime = (S + S * mul2 // WAD) + mul1 * N_COINS // K0 - mul2 * D // WAD

        D_plus = D * (neg_fprime + S) // neg_fprime
        D_minus = D * D // neg_fprime
        if WAD > K0:
            D_minus += D * (mul1 // neg_fprime) // WAD * (WAD - K0) // K0
        else:
            D_minus -= D * (mul1 // neg_fprime) // WAD * (K0 - WAD) // K0

        D = D_plus - D_minus if D_plus > D_minus else (D_minus - D_plus) // 2

        if abs(D - D_prev) * 10**14 < max(10**16, D):
            return D

    raise ValueError("newton_D did not converge")


def newton_y(ANN: int, gamma: int, x: tuple[int, int, int] | list[int], D: int,
             i: int) -> int:
    """``newton_y``: the balance ``x[i]`` given the other balances and ``D``."""
    x_sorted = list(x)
    x_sorted[i] = 0
    x_sorted = _sort(x_sorted)

    y = D // N_COINS
    K0_i = WAD
    S_i = 0
    convergence_limit = max(max(x_sorted[0] // 10**14, D // 10**14), 100)
    for j in range(2, N_COINS + 1):
        _x = x_sorted[N_COINS - j]
        y = y * D // (_x * N_COINS)
        S_i += _x
    for j in range(N_COINS - 1):
        K0_i = K0_i * x_sorted[j] * N_COINS // D

    for _ in range(255):
        y_prev = y
        K0 = K0_i * y * N_COINS // D
        S = S_i + y

        g1k0 = gamma + WAD
        g1k0 = g1k0 - K0 + 1 if g1k0 > K0 else K0 - g1k0 + 1
        mul1 = WAD * D // gamma * g1k0 // gamma * g1k0 * A_MULTIPLIER // ANN
        mul2 = WAD + 2 * WAD * K0 // g1k0

        yfprime = WAD * y + S * mul2 + mul1
        dyfprime = D * mul2
        if yfprime < dyfprime:
            y = y_prev // 2
            continue
        yfprime -= dyfprime
        fprime = yfprime // y

        y_minus = mul1 // fprime
        y_plus = (yfprime + WAD * D) // fprime + y_minus * WAD // K0
        y_minus += WAD * S // fprime
        y = y_prev // 2 if y_plus < y_minus else y_plus - y_minus

        if abs(y - y_prev) < max(convergence_limit, y // 10**14):
            return y

    raise ValueError("newton_y did not converge")


def get_dy(ANN: int, gamma: int, D: int, xp_raw: tuple[int, ...] | list[int],
           price_scale: tuple[int, ...] | list[int], precisions: tuple[int, ...] | list[int],
           i: int, j: int, dx: int, fee: int = 0) -> int:
    """``get_dy``: the output of swapping ``dx`` of coin ``i`` for coin ``j``.

    ``xp_raw`` are the raw balances; ``dx`` is added raw, then every coin is scaled
    by its precision and price scale before ``newton_y``. ``fee`` is the dynamic fee
    in 1e10 units (0 for the raw swap).
    """
    xp = list(xp_raw)
    xp[i] += dx
    xp[0] *= precisions[0]
    for k in range(N_COINS - 1):
        xp[k + 1] = xp[k + 1] * price_scale[k] * precisions[k + 1] // WAD
    y = newton_y(ANN, gamma, xp, D, j)
    dy = xp[j] - y - 1
    if j > 0:
        dy = dy * WAD // price_scale[j - 1]
    dy //= precisions[j]
    return dy - fee * dy // 10**10


def reduction_coefficient(x: tuple[int, ...] | list[int], fee_gamma: int) -> int:
    """``_reduction_coefficient``: how balanced the pool is, in [0, 1e18]."""
    s = x[0] + x[1] + x[2]
    k = WAD * N_COINS * x[0] // s
    k = k * N_COINS * x[1] // s
    k = k * N_COINS * x[2] // s
    if fee_gamma > 0:
        k = fee_gamma * WAD // (fee_gamma + WAD - k)
    return k


def swap_fee(xp: tuple[int, ...] | list[int], mid_fee: int, out_fee: int,
             fee_gamma: int) -> int:
    """``_fee``: ``mid_fee`` at balance, rising toward ``out_fee`` as the pool skews."""
    f = reduction_coefficient(xp, fee_gamma)
    return (mid_fee * f + out_fee * (WAD - f)) // WAD


def wad_exp(x: int) -> int:
    """``e^x`` in 1e18 fixed-point (a float exp; exact to ~1e-15)."""
    return int(math.exp(x / WAD) * WAD)


def alpha(tdiff: int, ma_time: int) -> int:
    """``_alpha``: the EMA decay ``e^(-tdiff/ma_time)`` in 1e18 fixed-point."""
    return wad_exp(-(tdiff * WAD) // ma_time)


def price_oracle(last_prices: int, price_scale: int, price_oracle: int,
                 tdiff: int, ma_time: int) -> int:
    """``price_oracle``: the EMA of the last price, capped at 2x price_scale."""
    a = alpha(tdiff, ma_time)
    return (min(last_prices, 2 * price_scale) * (WAD - a) + price_oracle * a) // WAD
