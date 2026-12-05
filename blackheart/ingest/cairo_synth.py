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
from dataclasses import replace
from typing import Optional

from .cairo import CairoContract, CairoFunction, scan_cairo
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
    declaration_only = any(a == "#[declaration_only]" for a in fn.attributes)
    state_changing = declaration_only or fn.writes_state() or any(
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
        declaration_only=declaration_only,
    )


def _is_mapping(typ: str) -> bool:
    base = typ.split("<")[0].strip()
    return base in ("Map", "LegacyMap")


#: A component guard that can be resolved to a concrete storage check.
_OWNER_GUARDS = ("assert_only_owner",)
#: State slots that are a trust root and keep their name when flattened.
_TRUST_SLOTS = ("owner", "admin", "governance", "authority")


def _component_field(contract: CairoContract, component_name: str) -> Optional[str]:
    for field, name in contract.substorage.items():
        if name == component_name:
            return field
    return None


def _component_functions(component: CairoContract,
                         alias: str) -> tuple[CairoFunction, ...]:
    marked = tuple(
        fn for fn in component.functions
        if fn.impl_name == alias and not fn.constructor)
    if marked:
        return marked
    return tuple(fn for fn in component.functions
                 if fn.external and not fn.constructor)


def _component_gap(contract: CairoContract, alias: str, component_name: str,
                   name: str = "") -> CairoFunction:
    """A named, unmodelled entry point for a component we could not compose."""
    label = f"{alias}.{name}" if name else f"<component {alias}: {component_name}>"
    return CairoFunction(
        name=label, attributes=("#[declaration_only]",), params="", returns="",
        body="", line=contract.line, evidence="", external=True)


def _contract_state(contract: CairoContract,
                    registry: dict[str, CairoContract],
                    ) -> tuple[dict[str, dict[str, str]], dict[str, str]]:
    """Flatten every substorage component's state into the contract's slots.

    The interpreter models ``self.x``, not a nested path, so ``vault.total``
    becomes ``vault_total``. A trust-root slot (``owner``) keeps its name when it
    is free, so the existing authorization invariant applies to it; the second
    component with an owner is prefixed instead of silently overwriting.
    """
    slot_maps: dict[str, dict[str, str]] = {}
    extra_state: dict[str, str] = {}
    reserved = {name for name in contract.state_vars if name not in contract.substorage}
    for field, component_name in contract.substorage.items():
        component = registry.get(component_name)
        if component is None:
            continue
        mapping: dict[str, str] = {}
        for slot in component.state_vars:
            flat = f"{field}_{slot}"
            if slot in _TRUST_SLOTS and slot not in reserved:
                flat = slot
            mapping[slot] = flat
            reserved.add(flat)
        slot_maps[field] = mapping
        extra_state.update({flat: component.state_vars[slot]
                            for slot, flat in mapping.items()})
    return slot_maps, extra_state


def _compose_component(contract: CairoContract, component: CairoContract,
                       field: str, alias: str,
                       slot_maps: dict[str, dict[str, str]],
                       ) -> list[CairoFunction]:
    """Inline a component's entry points under the contract's substorage field.

    A known owner guard is rewritten to the concrete caller check; an unknown
    guard call stays in the body and marks the operation unmodelled rather than
    being treated as satisfied.
    """
    composed: list[CairoFunction] = []
    slot_map = slot_maps.get(field, {})
    for fn in _component_functions(component, alias):
        body = fn.body
        for slot, flat in slot_map.items():
            body = re.sub(rf"self\.{re.escape(slot)}\b", f"self.{flat}", body)
        if "owner" in slot_map:
            owner = slot_map["owner"]
            for guard in _OWNER_GUARDS:
                body = re.sub(
                    rf"self\.{guard}\s*\(\s*\)",
                    f"assert(get_caller_address() == self.{owner}.read(), "
                    f"'not owner')",
                    body)
        for other in contract.substorage:
            other_owner = slot_maps.get(other, {}).get("owner")
            if not other_owner:
                continue
            for guard in _OWNER_GUARDS:
                body = re.sub(
                    rf"self\.{re.escape(other)}\.{guard}\s*\(\s*\)",
                    f"assert(get_caller_address() == self.{other_owner}.read(), "
                    f"'not owner')",
                    body)
        composed.append(replace(fn, body=body, external=True, constructor=False,
                                line=contract.line, evidence=""))
    return composed


def surfaces_from_report(report,
                         components: Optional[dict[str, CairoContract]] = None,
                         ) -> tuple[ContractSurface, ...]:
    """Recover every contract surface from an already-scanned report.

    ``components`` supplies components recovered from other files; components in
    this report are registered automatically. An alias that cannot be resolved, a
    missing substorage field, or a name collision becomes an explicit
    declaration-only entry point, so the coverage ledger reports it as
    unmodelled instead of the contract looking complete.
    """
    registry = dict(components or {})
    registry.update({component.name: component for component in report.components})
    surfaces: list[ContractSurface] = []
    for contract in report.contracts:
        slot_maps, extra_state = _contract_state(contract, registry)
        composed: list[CairoFunction] = []
        names = {fn.name for fn in contract.functions}
        for alias, component_name in contract.component_aliases.items():
            component = registry.get(component_name)
            field = _component_field(contract, component_name)
            if component is None or field is None:
                composed.append(_component_gap(contract, alias, component_name))
                continue
            for fn in _compose_component(
                    contract, component, field, alias, slot_maps):
                if fn.name in names:
                    composed.append(_component_gap(
                        contract, alias, component_name, fn.name))
                    continue
                names.add(fn.name)
                composed.append(fn)
        own_state = {name: typ for name, typ in contract.state_vars.items()
                     if name not in contract.substorage}
        state_vars = {**own_state, **extra_state}
        functions = tuple(
            [_function(fn, contract.name, state_vars) for fn in contract.functions]
            + [_function(fn, contract.name, state_vars) for fn in composed])
        state_types = tuple(
            (name, "mapping" if _is_mapping(typ) else _map_type(typ))
            for name, typ in state_vars.items())
        surfaces.append(ContractSurface(
            name=contract.name,
            kind="contract",
            path=contract.path or report.path,
            line=contract.line,
            functions=functions,
            state_vars=tuple(state_vars),
            state_types=state_types,
        ))
    return tuple(surfaces)


def cairo_surfaces(source: str, path: str = "<cairo>",
                   components: Optional[dict[str, CairoContract]] = None,
                   ) -> tuple[ContractSurface, ...]:
    """Recover every Starknet contract in one source file."""
    return surfaces_from_report(scan_cairo(source, path), components=components)


def cairo_to_surface(source: str, name: Optional[str] = None,
                     path: str = "<cairo>",
                     components: Optional[dict[str, CairoContract]] = None,
                     ) -> ContractSurface:
    """Recover one ``ContractSurface``; ``name`` selects among several."""
    surfaces = cairo_surfaces(source, path, components=components)
    if not surfaces:
        raise ValueError("no #[starknet::contract] module found")
    if name:
        for surface in surfaces:
            if surface.name == name:
                return surface
        raise ValueError(f"no contract named {name!r} in {path}")
    return surfaces[0]


def synthesize_cairo(source: str, name: Optional[str] = None,
                     path: str = "<cairo>",
                     components: Optional[dict[str, CairoContract]] = None,
                     ) -> tuple[SynthesizedTarget, SynthesisReport]:
    """Build the executable model for a Cairo contract."""
    return synthesize(cairo_to_surface(
        source, name=name, path=path, components=components))
