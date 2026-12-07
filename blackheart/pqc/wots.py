"""A WOTS+ chain signature, small enough to read and run.

A one-time signature scheme reveals, for each hash chain, a value part-way along
it. The verifier finishes the chain and compares it to the public value. The
security rests entirely on the signer never revealing two points on the same
chain -- which is exactly what a reused one-time key does.

Two signatures over different digests reveal two points per chain. The lower one
is then a prefix of the higher, so every value between them becomes computable,
and the attacker can sign any digest whose digits fall inside the revealed window.
That is a universal forgery for the key, not a partial one.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass

W = 16
"""Chain length: each byte of the digest is reduced to a digit in ``[0, W)``."""

K = 8
"""Number of chains. ``K * log2(W)`` bits of digest are covered."""


class WOTSError(ValueError):
    """Raised when a signature does not verify or a forgery is impossible."""


def _h(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _chain(seed: bytes, steps: int) -> bytes:
    if steps < 0:
        raise WOTSError("a chain is only walked forward")
    value = seed
    for _ in range(steps):
        value = _h(value)
    return value


def _digits(digest: bytes) -> tuple[int, ...]:
    return tuple(b % W for b in digest[:K])


@dataclass(frozen=True)
class WotsKeyPair:
    """A one-time key. ``secret`` signs exactly one digest."""

    secret: tuple[bytes, ...]
    public: tuple[bytes, ...]

    @classmethod
    def generate(cls) -> "WotsKeyPair":
        secret = tuple(secrets.token_bytes(32) for _ in range(K))
        return cls(secret=secret, public=tuple(_chain(s, W) for s in secret))


def sign(key: WotsKeyPair, digest: bytes) -> tuple[bytes, ...]:
    """Reveal one point per chain, ``digits[i]`` steps along chain ``i``."""
    return tuple(_chain(s, d) for s, d in zip(key.secret, _digits(digest)))


def verify(public: tuple[bytes, ...], digest: bytes,
           signature: tuple[bytes, ...]) -> bool:
    if len(signature) != len(public):
        return False
    return all(_chain(sig, W - d) == pub
               for pub, sig, d in zip(public, signature, _digits(digest)))


def disclosed_floor(signature: tuple[bytes, ...],
                    digest: bytes) -> tuple[int, ...]:
    """Per chain, the lowest private-chain step a signature has revealed.

    A signature value *is* a point on the private chain, so it hands the attacker
    every later point on that chain -- and nothing earlier.
    """
    return _digits(digest)


def forge_from_reuse(public: tuple[bytes, ...],
                     first: tuple[tuple[bytes, ...], bytes],
                     second: tuple[tuple[bytes, ...], bytes],
                     target_digest: bytes) -> tuple[bytes, ...]:
    """Forge a signature for ``target_digest`` from two signatures of one key.

    For each chain the attacker keeps the *further* revealed point and walks it
    back to the target digit, which is possible whenever the target digit is no
    greater than the furthest digit disclosed.
    """
    sig_a, digest_a = first
    sig_b, digest_b = second
    da, db = _digits(digest_a), _digits(digest_b)
    target = _digits(target_digest)

    forged: list[bytes] = []
    for i in range(len(public)):
        floor = min(da[i], db[i])
        if target[i] < floor:
            raise WOTSError(
                f"chain {i}: target digit {target[i]} is below the {floor} "
                "steps the two signatures disclosed")
        lowest = sig_a[i] if da[i] <= db[i] else sig_b[i]
        forged.append(_chain(lowest, target[i] - floor))
    return tuple(forged)
