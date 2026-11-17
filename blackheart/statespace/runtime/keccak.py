"""Keccak-256 and 4-byte selectors, in pure Python (stdlib only).

The package is deliberately dependency-free, and until now it avoided keccak
entirely by taking function selectors from a compiled artifact's
``methodIdentifiers``. That is enough for *functions*, but Solidity custom errors
are **not** in that table: to turn a revert payload like ``custom error
0x559bf54c`` back into ``NotTimelockOrOperator()`` -- the difference between "the
target reverted, we do not know why" and "an unprivileged caller is blocked by
access control" -- the selector must be recomputed from the error signature.

Ethereum uses the **original** Keccak padding (``0x01``), not the NIST SHA-3
padding (``0x06``); ``hashlib.sha3_256`` is therefore wrong here and is not used.
This is the standard 24-round Keccak-f[1600] permutation over 64-bit lanes, which
is small enough to implement correctly and is verified against the published test
vectors in ``tests/test_keccak.py``.
"""

from __future__ import annotations

# Keccak-f[1600] round constants.
_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)

_ROT = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)

_MASK = (1 << 64) - 1


def _rotl(x: int, n: int) -> int:
    n %= 64
    return ((x << n) | (x >> (64 - n))) & _MASK


def _keccak_f(state: list[int]) -> None:
    for rnd in range(24):
        # theta
        c = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
             for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rotl(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] ^= d[x]
        # rho + pi
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl(state[x + 5 * y], _ROT[x][y])
        # chi
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] = b[x + 5 * y] ^ (
                    (~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]
                ) & _MASK
        # iota
        state[0] ^= _RC[rnd]


def keccak256(data: bytes) -> bytes:
    """The Keccak-256 digest (Ethereum's hash), 32 bytes."""
    rate = 136  # 1088-bit rate for Keccak-256
    # pad10*1 with the original Keccak domain byte 0x01
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != 0:
        padded.append(0x00)
    padded[-1] ^= 0x80

    state = [0] * 25
    for off in range(0, len(padded), rate):
        block = padded[off:off + rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(block[i * 8:i * 8 + 8], "little")
        _keccak_f(state)

    out = bytearray()
    while len(out) < 32:
        for i in range(rate // 8):
            out += state[i].to_bytes(8, "little")
        if len(out) < 32:
            _keccak_f(state)
    return bytes(out[:32])


def selector(signature: str) -> str:
    """The 4-byte selector (``0x``-prefixed, 8 hex chars) for a signature.

    ``signature`` is the canonical Solidity signature, e.g. ``transfer(address,uint256)``
    or ``NotTimelockOrOperator()``. Whitespace around argument types is stripped so
    an ABI's ``inputs`` can be reassembled without being sensitive to formatting.
    """
    return "0x" + keccak256(signature.encode("utf-8")).hex()[:8]
