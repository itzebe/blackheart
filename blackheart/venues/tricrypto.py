"""Curve Tricrypto-NG: the invariant solver ``newton_D`` (and helpers).

Transcribed from ``CurveCryptoMath3Reference.vy``. The Newton iteration is exact;
``_icbrt`` is the integer cube root the Vyper ``_cbrt`` computes (a fixed-point
Newton with the same floor result). A converged ``D`` means "the invariant is
consistent for these balances", never "the pool is safe".
"""

from __future__ import annotations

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
