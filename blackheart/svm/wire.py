"""Solana wire format, built by hand so a probe needs nothing but an RPC.

Reading an account proves nothing about behaviour. The only honest way to ask a
program what it does is to send it an instruction -- and that needs a
serialised transaction. This module builds one from scratch: no SDK, no
dependency, no key material (a simulation needs no signature).

The layout is the legacy message: signatures, then the three-byte header, then
the account keys in the order the header implies, then the blockhash, then the
instructions.
"""

from __future__ import annotations

from dataclasses import dataclass

_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_INDEX = {c: i for i, c in enumerate(_ALPHABET)}

#: A signature is 64 bytes; a simulation signs nothing, so it sends zeros.
SIGNATURE_LEN = 64


class WireError(ValueError):
    """A value could not be represented on the wire."""


def b58encode(data: bytes) -> str:
    number = int.from_bytes(data, "big")
    out = ""
    while number:
        number, rem = divmod(number, 58)
        out = _ALPHABET[rem] + out
    return "1" * (len(data) - len(data.lstrip(b"\0"))) + out


def b58decode(text: str) -> bytes:
    number = 0
    for char in text:
        try:
            number = number * 58 + _INDEX[char]
        except KeyError as exc:
            raise WireError(f"not base58: {char!r}") from exc
    pad = len(text) - len(text.lstrip("1"))
    body = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    return b"\0" * pad + body


def compact_u16(value: int) -> bytes:
    """The short-vec length prefix Solana uses (1 or 2 bytes here)."""
    if value < 0:
        raise WireError("negative length")
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def pubkey_bytes(pubkey: str) -> bytes:
    raw = b58decode(pubkey)
    if len(raw) != 32:
        raise WireError(f"{pubkey!r} is {len(raw)} bytes, not a 32-byte key")
    return raw


@dataclass(frozen=True)
class AccountMeta:
    """One account an instruction touches, with the flags the program needs."""

    pubkey: str
    is_signer: bool = False
    is_writable: bool = False

    def to_dict(self) -> dict:
        return {"pubkey": self.pubkey, "is_signer": self.is_signer,
                "is_writable": self.is_writable}


@dataclass(frozen=True)
class Instruction:
    program_id: str
    accounts: tuple[AccountMeta, ...]
    data: bytes

    def to_dict(self) -> dict:
        return {"program": self.program_id,
                "accounts": [a.to_dict() for a in self.accounts],
                "data": b58encode(self.data)}


def _ordered_keys(payer: str, instructions: tuple[Instruction, ...]) -> list[tuple[str, bool, bool]]:
    """Payer first, then signers, then writable, then readonly.

    The message header is implied by this order, so the order is not cosmetic:
    a signer that lands after a non-signer makes the transaction invalid.
    """
    flags: dict[str, list[bool]] = {}

    def note(pubkey: str, signer: bool, writable: bool) -> None:
        current = flags.setdefault(pubkey, [False, False])
        current[0] = current[0] or signer
        current[1] = current[1] or writable

    note(payer, True, True)
    for ix in instructions:
        note(ix.program_id, False, False)
        for meta in ix.accounts:
            note(meta.pubkey, meta.is_signer, meta.is_writable)

    signers_w = [k for k, (s, w) in flags.items() if s and w and k != payer]
    signers_r = [k for k, (s, w) in flags.items() if s and not w]
    writable = [k for k, (s, w) in flags.items() if not s and w]
    readonly = [k for k, (s, w) in flags.items() if not s and not w]
    ordered = [payer] + signers_w + signers_r + writable + readonly
    return [(k, flags[k][0], flags[k][1]) for k in ordered]


def serialize_transaction(
    instructions: tuple[Instruction, ...] | list[Instruction],
    payer: str,
    recent_blockhash: str,
) -> tuple[bytes, dict]:
    """Serialise a legacy transaction with blank signatures.

    Returns the bytes and the account map, so a caller can report exactly which
    index each account took -- the first thing to check when a program rejects
    an account it was handed.
    """
    if not instructions:
        raise WireError("a transaction needs at least one instruction")
    ordered = _ordered_keys(payer, tuple(instructions))
    index = {pubkey: position for position, (pubkey, _, _) in enumerate(ordered)}

    num_signers = sum(1 for _, signer, _ in ordered if signer)
    num_readonly_signed = sum(1 for _, signer, writable in ordered if signer and not writable)
    num_readonly_unsigned = sum(1 for _, signer, writable in ordered if not signer and not writable)

    body = bytearray([num_signers, num_readonly_signed, num_readonly_unsigned])
    body += compact_u16(len(ordered))
    for pubkey, _, _ in ordered:
        body += pubkey_bytes(pubkey)
    body += pubkey_bytes(recent_blockhash)

    body += compact_u16(len(instructions))
    for ix in instructions:
        if len(ix.accounts) > 255:
            raise WireError("too many accounts for one instruction")
        body.append(index[ix.program_id])
        body += compact_u16(len(ix.accounts))
        body += bytes(index[m.pubkey] for m in ix.accounts)
        body += compact_u16(len(ix.data))
        body += ix.data

    transaction = compact_u16(num_signers) + b"\0" * (SIGNATURE_LEN * num_signers) + bytes(body)
    account_map = {
        "accounts": [
            {"index": i, "pubkey": k, "is_signer": s, "is_writable": w}
            for i, (k, s, w) in enumerate(ordered)
        ],
        "num_signers": num_signers,
    }
    return transaction, account_map
