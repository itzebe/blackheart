"""Turn a Cairo contract into the same executable model Solidity uses.

The scanner in :mod:`blackheart.ingest.cairo` recovers the surface; this module
translates that surface into the Solidity-shaped ``ContractSurface`` the existing
interpreter already understands, then reuses :func:`synthesize` unchanged. One
model, one certifier and one value engine serve every language.

Translation is deliberately literal: ``self.x.read()`` becomes ``x``,
``self.x.write(v)`` becomes ``x = v``, ``get_caller_address()`` becomes
``msg.sender`` and ``assert!(c)`` becomes ``require(c)``. Anything the
interpreter cannot read (``match``, ``loop``, a dispatcher call, a tuple-keyed
map) stays in the body and marks the operation *unmodelled*. No Cairo construct
is silently treated as a no-op.
"""

from __future__ import annotations

import re
from typing import Optional

from .cairo import CairoFunction, scan_cairo
from .solidity import ContractSurface, FunctionSurface
from .synthesize import SynthesisReport, SynthesizedTarget, synthesize

_TYPE_MAP = {
    "u256": "uint256", "u128": "uint128", "u64": "uint64", "u32": "uint32",
    "u16": "uint16", "u8": "uint8", "usize": "uint256", "felt252": "uint256",
    "i256": "int256", "i128": "int128", "i64": "int64", "i32": "int32",
    "i16": "int16", "i8": "int8", "ContractAddress": "address", "bool": "bool",
}


def _map_type(typ: str) -> str:
    """Map a Cairo type to the interpreter's vocabulary; unknown stays unknown.

    An unmapped type is returned as-is so the parameter domain is the
    conservative ``["0x"]``, never a guessed numeric range.
    """
    base = typ.split("<")[0].strip()
    return _TYPE_MAP.get(base, base or "uint256")


def _split_top(text: str, sep: str = ",") -> tuple[str, ...]:
    parts: list[str] = []
    depth = 0
    start = 0
    for i, char in enumerate(text):
        if char in "([{<":
            depth += 1
        elif char in ")]}>":
            depth -= 1
        elif char == sep and depth == 0:
            parts.append(text[start:i])
            start = i + 1
    parts.append(text[start:])
    return tuple(part.strip() for part in parts if part.strip())


def _paren_end(text: str, open_index: int) -> int:
    depth = 0
    for i in range(open_index, len(text)):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return i
    return len(text) - 1


def _params(raw: str, state_vars: dict[str, str]) -> tuple[tuple[str, ...], dict[str, str]]:
    params: list[str] = []
    renames: dict[str, str] = {}
    for part in _split_top(raw):
        if ":" not in part:
            continue
        name, typ = part.split(":", 1)
        name = name.strip()
        for prefix in ("ref ", "mut "):
            if name.startswith(prefix):
                name = name[len(prefix):].strip()
        if name == "self":
            continue
        if name in state_vars:
            new = f"arg_{name}"
            renames[name] = new
            name = new
        params.append(f"{_map_type(typ.strip())} {name}")
    return tuple(params), renames


def _rename_params(body: str, renames: dict[str, str]) -> str:
    for old, new in renames.items():
        body = re.sub(rf"(?<!self\.)\b{re.escape(old)}\b", new, body)
    return body


def _rewrite_calls(text: str) -> str:
    text = re.sub(r"(?:starknet::)?get_caller_address\s*\(\s*\)", "msg.sender", text)
    text = re.sub(r"(?:starknet::)?get_contract_address\s*\(\s*\)",
                  "address(this)", text)
    return text


def _rewrite_storage(text: str) -> str:
    while True:
        match = re.search(r"self\.([A-Za-z_]\w*)\.read\s*\(", text)
        if not match:
            break
        open_paren = match.end() - 1
        close = _paren_end(text, open_paren)
        args = _split_top(text[open_paren + 1:close])
        if len(args) == 0:
            replacement = match.group(1)
        elif len(args) == 1:
            replacement = f"{match.group(1)}[{args[0]}]"
        else:
            break
        text = text[:match.start()] + replacement + text[close + 1:]
    while True:
        match = re.search(r"self\.([A-Za-z_]\w*)\.write\s*\(", text)
        if not match:
            break
        open_paren = match.end() - 1
        close = _paren_end(text, open_paren)
        args = _split_top(text[open_paren + 1:close])
        if len(args) == 1:
            replacement = f"{match.group(1)} = {args[0]}"
        elif len(args) == 2:
            replacement = f"{match.group(1)}[{args[0]}] = {args[1]}"
        else:
            break
        text = text[:match.start()] + replacement + text[close + 1:]
    return text


def _rewrite_control(text: str) -> str:
    # `if cond {` -> `if (cond) {`. `if let` and multi-line conditions stay as-is
    # and are reported unmodelled by the interpreter.
    return re.sub(r"\bif\s+(?!let\b)([^{};\n]+?)\s*\{",
                  lambda m: f"if ({m.group(1).strip()}) {{", text)


def _rewrite_assertions(text: str) -> str:
    text = re.sub(r"\bassert!\s*\(", "require(", text)
    text = re.sub(r"\bassert\s*\(", "require(", text)
    text = re.sub(r"\bpanic!\s*\(", "revert(", text)
    return text


def _rewrite_lets(text: str) -> str:
    def repl(match: re.Match) -> str:
        name = match.group("name")
        typ = match.group("typ")
        return f"{_map_type(typ) if typ else 'uint256'} {name} = {match.group('val')}"

    return re.sub(
        r"\blet\s+(?:mut\s+)?(?P<name>[A-Za-z_]\w*)\s*"
        r"(?::\s*(?P<typ>[^=;\n]+?))?\s*=\s*(?P<val>[^;\n]+)",
        repl, text)


def _translate_body(body: str, renames: dict[str, str]) -> str:
    text = _rename_params(body, renames)
    text = _rewrite_calls(text)
    text = _rewrite_storage(text)
    text = _rewrite_control(text)
    text = _rewrite_assertions(text)
    text = _rewrite_lets(text)
    return text


def _returns(raw: str) -> tuple[str, ...]:
    raw = raw.strip().strip("()")
    if not raw:
        return ()
    return tuple(_map_type(part) for part in _split_top(raw))


def _function(fn: CairoFunction, contract: str,
              state_vars: dict[str, str]) -> FunctionSurface:
    params, renames = _params(fn.params, state_vars)
    body = _translate_body(fn.body, renames)
    state_changing = fn.writes_state() or any(
        token in body for token in ("call_contract", "Dispatcher", "replace_class"))
    return FunctionSurface(
        contract=contract,
        name=fn.name,
        signature=f"{fn.name}({', '.join(params)})",
        # A constructor runs at deployment. It is not an unprivileged attacker
        # operation, so it is not in the model alphabet; coverage marks it
        # unreachable rather than letting a deploy-time write fake a violation.
        visibility="external" if fn.external and not fn.constructor else "internal",
        mutability="nonpayable" if state_changing else "view",
        modifiers=(),
        params=params,
        body=body,
        line=fn.line,
        returns=_returns(fn.returns),
    )


def _is_mapping(typ: str) -> bool:
    base = typ.split("<")[0].strip()
    return base in ("Map", "LegacyMap")


def cairo_surfaces(source: str, path: str = "<cairo>") -> tuple[ContractSurface, ...]:
    """Recover every Starknet contract in one source file."""
    report = scan_cairo(source, path)
    surfaces: list[ContractSurface] = []
    for contract in report.contracts:
        functions = tuple(_function(fn, contract.name, contract.state_vars)
                          for fn in contract.functions)
        state_types = tuple(
            (name, "mapping" if _is_mapping(typ) else _map_type(typ))
            for name, typ in contract.state_vars.items())
        surfaces.append(ContractSurface(
            name=contract.name,
            kind="contract",
            path=path,
            line=contract.line,
            functions=functions,
            state_vars=tuple(contract.state_vars),
            state_types=state_types,
        ))
    return tuple(surfaces)


def cairo_to_surface(source: str, name: Optional[str] = None,
                     path: str = "<cairo>") -> ContractSurface:
    """Recover one ``ContractSurface``; ``name`` selects among several."""
    surfaces = cairo_surfaces(source, path)
    if not surfaces:
        raise ValueError("no #[starknet::contract] module found")
    if name:
        for surface in surfaces:
            if surface.name == name:
                return surface
        raise ValueError(f"no contract named {name!r} in {path}")
    return surfaces[0]


def synthesize_cairo(source: str, name: Optional[str] = None,
                     path: str = "<cairo>") -> tuple[SynthesizedTarget, SynthesisReport]:
    """Build the executable model for a Cairo contract."""
    return synthesize(cairo_to_surface(source, name=name, path=path))
