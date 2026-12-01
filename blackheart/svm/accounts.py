"""Reading Solana account data without an SDK.

Three things a probe cannot do without: read a little-endian integer, resolve an
address-lookup-table index to a pubkey, and walk a vector of account contexts.
Each is a few lines; each is easy to get subtly wrong, so each is checked.
"""

from __future__ import annotations

from dataclasses import dataclass

from .wire import WireError, b58encode

#: A lookup table is a 56-byte header followed by 32-byte addresses.
ALT_HEADER_LEN = 56
MAX_ALT_ENTRIES = 1000


class AccountError(ValueError):
    """Account data did not have the shape the caller assumed."""


def read_u32(buf: bytes, offset: int) -> int:
    return int.from_bytes(_slice(buf, offset, 4), "little")


def read_u64(buf: bytes, offset: int) -> int:
    return int.from_bytes(_slice(buf, offset, 8), "little")


def read_pubkey(buf: bytes, offset: int) -> str:
    return b58encode(_slice(buf, offset, 32))


def _slice(buf: bytes, offset: int, length: int) -> bytes:
    if offset < 0 or offset + length > len(buf):
        raise AccountError(
            f"read of {length} bytes at {offset} runs past {len(buf)}")
    return buf[offset:offset + length]


@dataclass(frozen=True)
class AltTable:
    """An on-chain address lookup table, resolved to plain pubkeys."""

    address: str
    addresses: tuple[str, ...]

    @classmethod
    def from_bytes(cls, address: str, data: bytes) -> "AltTable":
        """Locate the address array by exact fit, not by a remembered offset.

        The header is 56 bytes in practice, but a header that is one byte wrong
        produces a plausible-looking count and a wrong answer, so the count is
        accepted only when it consumes the account exactly.
        """
        for offset in range(0, min(len(data), 80)):
            count = read_u32(data, offset)
            if 1 <= count <= MAX_ALT_ENTRIES and offset + 4 + count * 32 == len(data):
                start = offset + 4
                return cls(address, tuple(
                    read_pubkey(data, start + i * 32) for i in range(count)))

        # The on-chain form carries no length prefix: the array starts after the
        # header and the count is whatever fills the account exactly.
        remainder = len(data) - ALT_HEADER_LEN
        if remainder > 0 and remainder % 32 == 0 and remainder // 32 <= MAX_ALT_ENTRIES:
            count = remainder // 32
            return cls(address, tuple(
                read_pubkey(data, ALT_HEADER_LEN + i * 32) for i in range(count)))

        raise AccountError(
            f"{address}: no exact-fit address array in {len(data)} bytes")

    def resolve(self, index: int) -> str:
        if not 0 <= index < len(self.addresses):
            raise AccountError(f"ALT index {index} outside 0..{len(self.addresses) - 1}")
        return self.addresses[index]


@dataclass(frozen=True)
class CpiContext:
    """One entry of a stored CPI account list: an ALT index and its flags."""

    alt_index: int
    is_signer: bool
    is_writable: bool

    def to_dict(self) -> dict:
        return {"alt_index": self.alt_index, "is_signer": self.is_signer,
                "is_writable": self.is_writable}


def decode_cpi_contexts(buf: bytes, offset: int) -> tuple[tuple[CpiContext, ...], int]:
    """Read a ``Vec<CpiInterfaceContext>``: u32 length, then 3 bytes each."""
    count = read_u32(buf, offset)
    if count > 64:
        raise AccountError(f"implausible CPI context count {count} at {offset}")
    contexts = []
    cursor = offset + 4
    for _ in range(count):
        alt_index, signer, writable = _slice(buf, cursor, 3)
        contexts.append(CpiContext(alt_index, bool(signer), bool(writable)))
        cursor += 3
    return tuple(contexts), cursor


def decode_nested_cpi_contexts(
    buf: bytes, offset: int
) -> tuple[tuple[tuple[CpiContext, ...], ...], int]:
    """Read a ``Vec<Vec<CpiInterfaceContext>>`` (one list per emission)."""
    count = read_u32(buf, offset)
    if count > 32:
        raise AccountError(f"implausible nested CPI count {count} at {offset}")
    cursor = offset + 4
    groups = []
    for _ in range(count):
        group, cursor = decode_cpi_contexts(buf, cursor)
        groups.append(group)
    return tuple(groups), cursor


def resolve_contexts(contexts: tuple[CpiContext, ...], table: AltTable) -> tuple[dict, ...]:
    """Turn stored ALT indices into concrete account metas."""
    return tuple(
        {"pubkey": table.resolve(c.alt_index), "is_signer": c.is_signer,
         "is_writable": c.is_writable}
        for c in contexts
    )


__all__ = [
    "AccountError", "AltTable", "CpiContext", "ALT_HEADER_LEN",
    "read_u32", "read_u64", "read_pubkey", "decode_cpi_contexts",
    "decode_nested_cpi_contexts", "resolve_contexts", "WireError",
]
