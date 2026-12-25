"""Resolve a model field path to a storage read, from the compiler's own layout.

Storage is the contract's memory, and a wrong slot reads a different variable --
the one defect worse than a gap. Packing, struct member offsets, array and
mapping encodings, inherited slots and OZ 5 namespaced storage are all decided by
the compiler, so this module reads solc's ``storageLayout`` and refuses a field
it cannot place rather than compute a slot by hand.

It also spells a witness argument from the ABI, so an overload is picked by its
parameter names and a non-scalar (array, ``bytes``, ``string``, struct) is
rendered in the canonical type instead of refused.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable, Optional

_LITERAL = re.compile(r"^\d+$")
_HEX = re.compile(r"0x[0-9a-fA-F]*$")
_FIXED_ARRAY = re.compile(r"^(.*)\[(\d+)\]$")


def _int(text: Any) -> int:
    text = str(text).strip()
    return int(text, 16) if text.lower().startswith("0x") else int(text)


@dataclass(frozen=True)
class Leaf:
    """A scalar slot the model reads or writes, with its packing offset."""

    slot: str          # a decimal literal or a Solidity uint256-valued expression
    offset: int        # byte offset within the slot
    tid: str           # compiler type id
    kind: str = "value"  # "value" (a scalar) or "length" (a dynamic array)


class StorageLayout:
    """A contract's solc ``storageLayout`` (``{"storage": [...], "types": {...}}``)."""

    def __init__(self, layout: dict):
        self.storage: dict[str, dict] = {}
        for item in (layout.get("storage") or []):
            if isinstance(item, dict) and "label" in item:
                self.storage[str(item["label"])] = item
        raw = layout.get("types") or {}
        self.types: dict[str, dict] = dict(raw) if isinstance(raw, dict) else {}

    # -- public -----------------------------------------------------------
    def label(self, tid: str) -> str:
        return str((self.types.get(tid) or {}).get("label", ""))

    def resolve(self, segments: Iterable[str],
                collect: Optional[list] = None) -> Optional[Leaf]:
        """The scalar leaf a dotted state path names, or ``None``.

        ``collect`` records every dynamic-array slot and index the path walks,
        so a seed can set each array's length to the highest index it fills.
        """
        parts = [p for p in segments if p != ""]
        if not parts:
            return None
        entry = self.storage.get(parts[0])
        if entry is None:
            return None
        return self._resolve(str(entry.get("type", "")), str(_int(entry.get("slot", 0))),
                             _int(entry.get("offset", 0)), parts[1:], collect)

    def read_expr(self, leaf: Leaf, var_expr: str) -> str:
        """A Solidity expression that reads ``leaf`` from the deployed contract."""
        if leaf.kind == "length":
            return f"uint256(vm.load(address({var_expr}), bytes32(uint256({leaf.slot}))))"
        word = f"uint256(vm.load(address({var_expr}), bytes32(uint256({leaf.slot}))))"
        return _scalar_read(word, leaf.offset, leaf.tid, self.types)

    def seed_word(self, leaf: Leaf, value: int) -> str:
        """The packed word contribution of one seeded scalar."""
        nbytes = _bytes_of(leaf.tid, self.types)
        mask = (1 << (8 * nbytes)) - 1 if nbytes < 32 else (1 << 256) - 1
        literal = str(value) if value >= 0 else f"int256({value})"
        return f"((uint256({literal}) & {mask}) << {8 * leaf.offset})"

    # -- internals --------------------------------------------------------
    def _resolve(self, tid: str, slot: str, offset: int,
                 rest: list[str], collect: Optional[list] = None) -> Optional[Leaf]:
        meta = self.types.get(tid) or {}
        encoding = meta.get("encoding")
        if encoding == "mapping":
            if not rest:
                return None
            key = _key_literal(rest[0], str(meta.get("key", "")), self.types)
            if key is None:
                return None
            base = f"keccak256(abi.encode({key}, bytes32(uint256({slot}))))"
            return self._resolve(str(meta.get("value", "")), base, 0, rest[1:], collect)
        if encoding == "dynamic_array":
            if not rest or rest[0] == "length":
                return Leaf(slot, 0, tid, "length")
            if not _LITERAL.match(rest[0]):
                return None
            base = str(meta.get("base", ""))
            size = _bytes_of(base, self.types)
            if size <= 0:
                return None
            if collect is not None:
                collect.append((slot, int(rest[0])))
            byte_off = int(rest[0]) * size
            elem = f"keccak256(abi.encode(bytes32(uint256({slot})))) + {byte_off // 32}"
            return self._resolve(base, elem, byte_off % 32, rest[1:], collect)
        if encoding == "bytes":
            return None  # a string/bytes blob is not a numeric relation field
        members = meta.get("members")
        if members:
            if not rest:
                return None
            for member in members:
                if str(member.get("label")) != rest[0]:
                    continue
                delta = _int(member.get("slot", 0))
                moved = slot if delta == 0 else f"({slot}) + {delta}"
                return self._resolve(str(member.get("type", "")), moved,
                                     offset + _int(member.get("offset", 0)), rest[1:], collect)
            return None
        if rest:
            return None  # a scalar has no members
        return Leaf(slot, offset, tid, "value")


def _bytes_of(tid: str, types: dict[str, dict]) -> int:
    meta = types.get(tid) or {}
    try:
        return int(str(meta.get("numberOfBytes", "32")))
    except (TypeError, ValueError):
        return 32


def _scalar_read(word: str, offset: int, tid: str, types: dict[str, dict]) -> str:
    label = str((types.get(tid) or {}).get("label", ""))
    shift = f"({word} >> {8 * offset})" if offset else word
    if label == "bool":
        return f"(({word} >> {8 * offset}) & 1)"
    if label.startswith("address") or label.startswith("contract "):
        return f"uint160({shift})"
    if label.startswith("int"):
        bits = int(label[3:]) if label[3:].isdigit() else 256
        return f"int256({shift})" if bits == 256 else f"int256(int{bits}({shift}))"
    if label.startswith("uint"):
        bits = int(label[4:]) if label[4:].isdigit() else 256
        return shift if bits == 256 else f"uint{bits}({shift})"
    if label.startswith("enum "):
        return f"(({word} >> {8 * offset}) & 0xff)"
    if label.startswith("bytes"):
        return shift
    nbytes = _bytes_of(tid, types)
    if offset == 0 and nbytes >= 32:
        return word
    mask = (1 << (8 * nbytes)) - 1
    return f"(({word} >> {8 * offset}) & {mask})"


def _key_literal(key: str, tid: str, types: dict[str, dict]) -> Optional[str]:
    label = str((types.get(tid) or {}).get("label", ""))
    if label.startswith("address") or label.startswith("contract "):
        return _address_literal(key)
    if label == "bool":
        return key if key in ("true", "false") else None
    if label.startswith(("uint", "int")) or label.startswith("enum "):
        return key if re.fullmatch(r"-?\d+", key) else None
    if label == "bytes32":
        return f"bytes32({key})" if _HEX.match(key) and len(key) == 66 else (
            key if re.fullmatch(r"\d+", key) else None)
    return None


def _address_literal(key: str) -> Optional[str]:
    if key == "target" or key == "this":
        return None  # the caller supplies the contract variable, not a literal
    if _HEX.match(key) and len(key) == 42:
        return f"address({key})"
    if re.fullmatch(r"[A-Za-z_]\w*", key) or ":" in key:
        return f'_addr("{key}")'
    return None


# ---------------------------------------------------------------------------
# ABI: pick an overload and spell a witness argument
# ---------------------------------------------------------------------------

def choose_overload(abi: Iterable[dict], name: str,
                    param_names: Iterable[str]) -> Optional[dict]:
    """The one ABI function ``name`` whose input names are exactly ``param_names``."""
    wanted = set(param_names)
    candidates = [item for item in abi
                  if item.get("type") == "function" and item.get("name") == name]
    if not candidates:
        return None
    if len(candidates) == 1:
        return candidates[0]
    exact = [c for c in candidates
             if {str(i.get("name", "")) for i in c.get("inputs") or []} == wanted]
    if len(exact) == 1:
        return exact[0]
    if len(exact) > 1:
        return None
    by_arity = [c for c in candidates if len(c.get("inputs") or []) == len(wanted)]
    return by_arity[0] if len(by_arity) == 1 else None


def render_argument(value: Any, abi_input: dict, *, contract_var: str,
                    names: dict[str, str]) -> Optional[str]:
    """A Solidity expression for one witness argument, or ``None`` if unspellable."""
    typ = str(abi_input.get("type", ""))
    if typ.endswith("[]"):
        items = _sequence(value)
        if items is None:
            return None
        elem = {"type": typ[:-2], "components": abi_input.get("components")}
        parts: list[str] = []
        for v in items:
            rendered = render_argument(v, elem, contract_var=contract_var, names=names)
            if rendered is None:
                return None
            parts.append(rendered)
        return "[" + ", ".join(parts) + "]"
    fixed = _FIXED_ARRAY.match(typ)
    if fixed:
        items = _sequence(value)
        if items is None or len(items) != int(fixed.group(2)):
            return None
        elem = {"type": fixed.group(1), "components": abi_input.get("components")}
        parts = []
        for v in items:
            rendered = render_argument(v, elem, contract_var=contract_var, names=names)
            if rendered is None:
                return None
            parts.append(rendered)
        return "[" + ", ".join(parts) + "]"
    if typ == "tuple":
        if not isinstance(value, dict):
            return None
        fields = []
        for component in abi_input.get("components") or []:
            key = str(component.get("name", ""))
            if key not in value:
                return None
            rendered = render_argument(value[key], component,
                                       contract_var=contract_var, names=names)
            if rendered is None:
                return None
            fields.append(f"{key}: {rendered}")
        struct = _struct_name(abi_input)
        if struct is None:
            return None
        return f"{struct}({{" + ", ".join(fields) + "})"
    if typ in ("address", "address payable"):
        return _arg_address(value, names)
    if typ == "string":
        return f'"{value}"' if isinstance(value, str) else None
    if typ == "bytes":
        return _arg_bytes(value)
    if typ.startswith("bytes") and typ[5:].isdigit():
        return _arg_fixed_bytes(value, int(typ[5:]))
    if typ == "bool":
        if isinstance(value, bool):
            return "true" if value else "false"
        if isinstance(value, int):
            return "true" if value else "false"
        return None
    if re.fullmatch(r"u?int\d+", typ):
        if isinstance(value, bool):
            return "1" if value else "0"
        if isinstance(value, int):
            return str(value) if value >= 0 else f"-{abs(value)}"
        if isinstance(value, str) and re.fullmatch(r"-?\d+", value):
            return value
        return None
    return None


def _sequence(value: Any) -> Optional[list]:
    if isinstance(value, (list, tuple)):
        return list(value)
    if isinstance(value, dict):
        try:
            return [value[k] for k in sorted(value, key=lambda k: int(k))]
        except (TypeError, ValueError):
            return None
    return None


def _arg_address(value: Any, names: dict[str, str]) -> Optional[str]:
    if isinstance(value, str):
        if value in names:
            return f"address({names[value]})"
        if _HEX.match(value) and len(value) == 42:
            return f"address({value})"
        if value in ("target", "this"):
            return None
        if re.fullmatch(r"[A-Za-z_][\w:.-]*", value):
            return f'_addr("{value}")'
    return None


def _arg_bytes(value: Any) -> Optional[str]:
    if isinstance(value, (bytes, bytearray)):
        return f'hex"{bytes(value).hex()}"'
    if isinstance(value, str):
        if value.startswith("0x") and _HEX.match(value):
            return f'hex"{value[2:]}"'
        return f'bytes("{value}")'
    return None


def _arg_fixed_bytes(value: Any, size: int) -> Optional[str]:
    width = 8 * size
    if isinstance(value, (bytes, bytearray)):
        return f'bytes{size}(hex"{bytes(value).hex()}")' if len(value) == size else None
    if isinstance(value, str) and value.startswith("0x") and len(value) == 2 + size * 2:
        return f"bytes{size}({value})"
    if isinstance(value, int):
        return (f"bytes{size}(uint{width}({value}))" if width < 256
                else f"bytes32(uint256({value}))")
    return None


def _struct_name(abi_input: dict) -> Optional[str]:
    text = str(abi_input.get("internalType", ""))
    if text.startswith("struct "):
        text = text[len("struct "):]
    text = text.split(".")[-1]
    return text if re.fullmatch(r"[A-Za-z_]\w*", text) else None
