"""Calldata a blind function accepts: its selector plus construct-shaped args.

The point is not a general ABI encoder. It is that an operator cannot easily
write the calldata for the exact functions the model skipped -- the selector
comes from the canonical signature, and the arguments come from the construct
that defeated the model (an array length for a loop, arbitrary words for
assembly, boundaries for everything else).
"""

from __future__ import annotations

import random
import re

from ..deployed import keccak256

_ALIAS = {"uint": "uint256", "int": "int256", "byte": "bytes1"}
_BASE = re.compile(
    r"^(u?int(8|16|24|32|40|48|56|64|72|80|88|96|104|112|120|128|136|144|152|"
    r"160|168|176|184|192|200|208|216|224|232|240|248|256)?"
    r"|address|bool|bytes([1-9]|[12][0-9]|3[0-2])?|string|bytes)$")

_UINT_MAX = 2 ** 256 - 1
_ADDRESS = 0xA11CE
_ARRAY_VALUES = ((), (0,), (1,), (2,), (_UINT_MAX,), (0, 1), (1, 2, 3), (0, 0, 1, 1))


def canonical_type(text: str) -> str:
    """The ABI spelling of one parameter declaration (``uint[] calldata xs`` ->
    ``uint256[]``). An empty result means the type is not one this encoder knows."""
    token = (text or "").strip()
    if not token:
        return ""
    token = token.split()[0]
    for location in ("memory", "calldata", "storage"):
        token = token.replace(location, "")
    token = token.strip()
    base, suffix = token, ""
    while base.endswith("[]"):
        base, suffix = base[:-2], suffix + "[]"
    return _ALIAS.get(base, base) + suffix


def _base_type(abi_type: str) -> str:
    return abi_type[:-2] if abi_type.endswith("[]") else abi_type


def _known(abi_type: str) -> bool:
    return bool(abi_type) and bool(_BASE.match(_base_type(abi_type)))


def signature(function) -> str:
    return f"{function.name}({','.join(canonical_type(p) for p in function.params)})"


def selector(function) -> bytes | None:
    """The 4-byte selector, or ``None`` when a parameter is a type this cannot
    spell (a struct or a tuple); the campaign then fuzzes without a selector."""
    types = [canonical_type(p) for p in function.params]
    if any(not _known(t) for t in types):
        return None
    return keccak256(signature(function).encode())[:4]


def _dynamic(abi_type: str) -> bool:
    return abi_type.endswith("[]") or abi_type in ("bytes", "string")


def _static(abi_type: str, value) -> bytes:
    if abi_type == "bool":
        value = 1 if value else 0
    return int(value).to_bytes(32, "big")


def _tail(abi_type: str, value) -> bytes:
    if abi_type in ("bytes", "string"):
        data = value if isinstance(value, bytes) else str(value).encode()
        return (len(data).to_bytes(32, "big") + data
                + b"\x00" * ((32 - len(data) % 32) % 32))
    items = [int(item) for item in value]
    return (len(items).to_bytes(32, "big")
            + b"".join(item.to_bytes(32, "big") for item in items))


def encode_arguments(types: list[str], values: list) -> bytes:
    head_size = 32 * len(types)
    head: list[bytes] = []
    tail = b""
    for abi_type, value in zip(types, values):
        if _dynamic(abi_type):
            head.append((head_size + len(tail)).to_bytes(32, "big"))
            tail += _tail(abi_type, value)
        else:
            head.append(_static(abi_type, value))
    return b"".join(head) + tail


def _default(abi_type: str):
    return b"" if abi_type in ("bytes", "string") else ([] if _dynamic(abi_type) else 0)


def _options(abi_type: str, rng: random.Random) -> list:
    if abi_type in ("bytes", "string"):
        return [b"", b"\x00", b"\xff" * 4, b"\x01" * 33]
    if _dynamic(abi_type):
        return [list(values) for values in _ARRAY_VALUES]
    if abi_type == "address":
        return [0, 1, _ADDRESS, _UINT_MAX]
    if abi_type == "bool":
        return [0, 1]
    return [0, 1, 2, _UINT_MAX, rng.randrange(_UINT_MAX)]


def seed_calldatas(region, surface, *, budget: int = 64,
                   seed: int = 0) -> list[bytes]:
    """Deterministic calldata seeds for one blind region."""
    rng = random.Random(seed)
    function = next((f for f in getattr(surface, "functions", ())
                     if f.name == region.function), None)
    if function is None:
        return [b""]
    types = [canonical_type(p) for p in function.params]
    prefix = selector(function)
    out: list[bytes] = []

    def add(calldata: bytes) -> None:
        if calldata not in out:
            out.append(calldata)

    if prefix is not None:
        add(prefix)
        defaults = [_default(t) for t in types]
        add(prefix + encode_arguments(types, defaults))
        for index, abi_type in enumerate(types):
            for option in _options(abi_type, rng):
                values = list(defaults)
                values[index] = option
                add(prefix + encode_arguments(types, values))
        # All parameters at an extreme at once: a loop over an array often only
        # misbehaves when a second argument is also non-trivial.
        for option in _options(types[0], rng)[:3] if types else ():
            values = [option] + [_options(t, rng)[-1] for t in types[1:]]
            add(prefix + encode_arguments(types, values))
    if not out:
        # No selector (a struct parameter) or no declared parameter: send raw
        # words so the fallback path is still exercised. Weaker, and visible.
        add(b"")
        for _ in range(4):
            add(rng.randrange(_UINT_MAX).to_bytes(32, "big"))
    # Assembly and an unread helper take no declared arguments from us; give the
    # fallback path arbitrary words, including odd byte lengths.
    if set(region.constructs) & {"inline-assembly", "unmodelled-helper-call",
                                 "unmodelled-function"}:
        for length in (1, 3, 31, 32, 33, 64, 96):
            add(bytes(rng.randrange(256) for _ in range(length)))
        for _ in range(8):
            add(bytes(rng.randrange(256) for _ in range(4))
                + rng.randrange(_UINT_MAX).to_bytes(32, "big"))
    return out[:max(budget, 1)]
