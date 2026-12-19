"""Recover the scanner's surface from solc's AST, not from a lexer.

The lexer scanner in :mod:`blackheart.ingest.solidity` is deliberately
dependency-free and tolerant of partial source. A compiler AST is the stronger
input when one is available: it already resolved inheritance, struct fields,
modifier names, parameter types and return types. This module maps that AST into
the same :class:`ContractSurface` / :class:`FunctionSurface` objects, so every
downstream engine -- synthesis, certification, pricing, verification -- consumes
one model shape regardless of where the surface came from.

Nothing is guessed. A node whose ``src`` cannot be resolved keeps an empty body
and is therefore unmodelled by the interpreter, never silently treated as a
no-op. A source unit with no contract definitions returns an empty tuple.
"""

from __future__ import annotations

from pathlib import Path

import re
from typing import Any, Iterable, Optional

from .solidity import ContractSurface, FunctionSurface, scan_imports


def _source_list(sources: dict[str, str] | Iterable[str] | None) -> list[str]:
    if sources is None:
        return []
    if isinstance(sources, dict):
        return [sources[k] for k in sorted(sources)]
    return [str(s) for s in sources]


def _src(src: Any) -> tuple[int, int, int]:
    if not isinstance(src, str):
        return 0, 0, 0
    parts = src.split(":")
    try:
        start = int(parts[0])
        length = int(parts[1])
        index = int(parts[2]) if len(parts) > 2 else 0
    except (ValueError, IndexError):
        return 0, 0, 0
    return start, length, index


def _path_for(paths: Any, index: int, fallback: str) -> str:
    """The file's name for evidence. A surface must never carry its own text."""
    if isinstance(paths, str):
        return paths
    if 0 <= index < len(paths):
        return paths[index]
    return fallback


def _source_for(sources: Any, index: int) -> str:
    """The text a ``src`` index names.

    A single source unit's AST carries its own ``absolutePath``, and its ``src``
    offsets are relative to *that* file. Resolving the text by the index alone
    meant a caller that could not reproduce solc's global source order handed
    every contract another file's text -- or an empty string, which silently
    emptied every ``FunctionSurface.body``.
    """
    if isinstance(sources, str):
        return sources
    if 0 <= index < len(sources):
        return sources[index]
    return ""


def _slice(text: str, src: Any) -> str:
    """Cut the source using solc's ``src``, which is a *byte* offset/length.

    Slicing the ``str`` directly is only correct for pure-ASCII files: a single
    multi-byte character (an em dash in a doc comment, a unicode string) shifts
    every later ``src`` ahead of its character index, and the statement slice
    comes back short at the front -- e.g. ``require(x, "y")`` reads ``e(x, " ")``.
    Decode the bytes so the offset means what solc says it means.
    """
    start, length, _ = _src(src)
    if length <= 0 or start < 0:
        return ""
    data = text.encode("utf-8")
    if start >= len(data):
        return ""
    return data[start:start + length].decode("utf-8", errors="replace")


def _line(text: str, src: Any) -> int:
    start, _, _ = _src(src)
    if start < 0:
        return 1
    prefix = text.encode("utf-8")[:start].decode("utf-8", errors="replace")
    return prefix.count("\n") + 1


_CONTRACT_TYPE = re.compile(r"^(?:contract|interface|library)\s+(\w+)")
#: ``struct Pool.Info`` / ``enum Kind`` -- the lexer spells both by the bare name.
_USER_TYPE = re.compile(r"^(?:struct|enum)\s+(\w+)(?:\.(\w+))?$")
_LOCATION_SUFFIX = re.compile(r"\s+(?:storage\s+(?:pointer|ref)|memory|calldata)$")


def _type_string(node: dict) -> str:
    """The declared type in the surface's own vocabulary.

    solc spells a user-defined type ``contract Vault storage pointer``; the
    scanner spells it ``Vault``. Both front ends feed the same link resolver, so
    the compiler spelling must be normalised here or a call through a declared
    contract type becomes an unresolved external call -- and an edge the model
    silently drops.
    """
    desc = node.get("typeDescriptions") or {}
    value = desc.get("typeString") if isinstance(desc, dict) else ""
    if not value:
        name = node.get("typeName") or {}
        value = (name.get("name") or name.get("typeString") or "") \
            if isinstance(name, dict) else ""
    if not value:
        return ""
    text = _LOCATION_SUFFIX.sub("", str(value))
    match = _CONTRACT_TYPE.match(text)
    if match:
        return match.group(1)
    # ``struct Pool.Info`` is ``Info`` in the lexer's vocabulary; two front ends
    # that spell a struct differently make the struct index miss every literal.
    user = _USER_TYPE.match(text)
    if user:
        return user.group(2) or user.group(1)
    return text


def _param(node: dict) -> str:
    typ = _type_string(node)
    name = str(node.get("name") or "")
    return f"{typ} {name}".strip()


def _signature(name: str, params: Iterable[dict]) -> str:
    return f"{name}({','.join(_type_string(p) for p in params)})"


def _body(text: str, node: dict) -> str:
    raw = _slice(text, node.get("src"))
    if not raw:
        return ""
    start, end = raw.find("{"), raw.rfind("}")
    if 0 <= start < end:
        return raw[start + 1:end]
    return raw


def _modifier_names(node: dict) -> tuple[str, ...]:
    names: list[str] = []
    for mod in node.get("modifiers") or []:
        if not isinstance(mod, dict):
            continue
        name = (mod.get("modifierName") or {}).get("name")
        if name and name not in names:
            names.append(str(name))
    return tuple(names)


def _modifier_calls(node: dict, text: str) -> tuple[str, ...]:
    """The modifier invocations as written, arguments included.

    ``synthesize`` binds a modifier's declared parameters to the arguments at the
    call site. With the name alone the body's ``token`` stayed an unknown
    identifier and every caller of ``onlyValidToken(tokenIn)`` was refused, so
    the AST front end must carry the invocation, not just the name.
    """
    calls: list[str] = []
    for mod in node.get("modifiers") or []:
        if not isinstance(mod, dict):
            continue
        name = (mod.get("modifierName") or {}).get("name")
        if not name:
            continue
        args = [_slice(text, arg.get("src")).strip()
                for arg in (mod.get("arguments") or [])
                if isinstance(arg, dict)]
        call = f"{name}({', '.join(args)})" if args else str(name)
        if call not in calls:
            calls.append(call)
    return tuple(calls)


def _function(node: dict, contract: str, text: str) -> Optional[FunctionSurface]:
    if node.get("nodeType") != "FunctionDefinition":
        return None
    kind = str(node.get("kind") or "function")
    if kind == "constructor" or node.get("isConstructor"):
        return None
    # The lexer names the pre-0.6 unnamed fallback ``fallback``; the compiler AST
    # calls it kind ``function`` with no name. Both front ends must agree, or the
    # coverage ledger cannot match the surface to the model.
    name = str(node.get("name") or
               ("fallback" if kind == "function" else kind))
    params_node = node.get("parameters") or {}
    params = tuple(_param(p) for p in (params_node.get("parameters") or [])
                   if isinstance(p, dict))
    returns_node = node.get("returnParameters") or {}
    # A named return parameter (``returns (uint256 amount)``) is a declared local
    # the body writes, so the surface must carry its name exactly as the lexer
    # does; with the type alone the implicit return read an identifier that does
    # not exist and the whole function was refused.
    returns = tuple(_param(p) for p in (returns_node.get("parameters") or [])
                    if isinstance(p, dict))
    visibility = str(node.get("visibility") or "public")
    raw = _slice(text, node.get("src")) or ""
    declaration_only = (node.get("implemented") is False
                        or (not isinstance(node.get("body"), dict)
                            and "{" not in raw))
    if node.get("stateMutability"):
        mutability = str(node["stateMutability"])
    elif node.get("constant"):
        # solc 0.4 has no stateMutability: constant/payable are booleans.
        mutability = "view"
    elif node.get("payable"):
        mutability = "payable"
    else:
        mutability = "nonpayable"
    return FunctionSurface(
        contract=contract,
        name=name,
        signature=_signature(name, params_node.get("parameters") or []),
        visibility=visibility,
        mutability=mutability,
        modifiers=_modifier_names(node),
        modifier_calls=_modifier_calls(node, text),
        params=params,
        body=_body(text, node),
        line=_line(text, node.get("src")),
        returns=returns,
        declaration_only=declaration_only,
    )


def _contract(node: dict, sources: list[str],
              pragma: str = "",
              paths: Optional[list[str]] = None,
              file_constants: tuple[tuple[str, str], ...] = ()) -> Optional[ContractSurface]:
    if node.get("nodeType") != "ContractDefinition":
        return None
    text = _source_for(sources, _src(node.get("src"))[2])
    name = str(node.get("name") or "")
    state_vars: list[str] = []
    modifier_bodies: list[tuple[str, str]] = []
    modifier_params: list[tuple[str, tuple[str, ...]]] = []
    state_types: list[tuple[str, str]] = []
    state_inits: list[tuple[str, str]] = []
    structs: list[tuple[str, tuple[tuple[str, str], ...]]] = []
    enums: list[tuple[str, tuple[str, ...]]] = []
    modifiers: list[str] = []
    events: list[str] = []
    functions: list[FunctionSurface] = []
    bases: list[str] = []
    for base in node.get("baseContracts") or []:
        if not isinstance(base, dict):
            continue
        base_name = (base.get("baseName") or {}).get("name")
        if base_name:
            bases.append(str(base_name))
    for child in node.get("nodes") or []:
        if not isinstance(child, dict):
            continue
        kind = child.get("nodeType")
        if kind == "VariableDeclaration" and child.get("stateVariable"):
            var = str(child.get("name") or "")
            if var:
                state_vars.append(var)
                state_types.append((var, _type_string(child)))
                value = child.get("value")
                if isinstance(value, dict) and value.get("src"):
                    init = _slice(text, value.get("src")).strip()
                    if init:
                        state_inits.append((var, init))
        elif kind == "StructDefinition":
            members = tuple(
                (str(m.get("name") or ""), _type_string(m))
                for m in (child.get("members") or []) if isinstance(m, dict)
            )
            structs.append((str(child.get("name") or ""), members))
        elif kind == "EnumDefinition":
            # A declaration, not a body: ``Types.MarketPermission.ACTIVE`` folds
            # to its index only when the enum is known, and a comparison left
            # unfolded refused the whole function that guarded on it.
            member_names = tuple(
                str(m.get("name") or "")
                for m in (child.get("members") or []) if isinstance(m, dict)
            )
            enum = str(child.get("name") or "")
            if enum and member_names:
                enums.append((enum, member_names))
        elif kind == "ModifierDefinition":
            mod = str(child.get("name") or "")
            if mod:
                modifiers.append(mod)
                # The body is what a guard modifier *does*; a name alone left
                # every inherited ``onlyInitializing``/``onlyOwner`` unmodelled.
                body_node = child.get("body")
                if isinstance(body_node, dict) and body_node.get("src"):
                    modifier_bodies.append(
                        (mod, _slice(text, body_node.get("src"))))
                params_node = child.get("parameters") or {}
                names = tuple(
                    str(p.get("name") or "")
                    for p in (params_node.get("parameters") or [])
                    if isinstance(p, dict)
                )
                modifier_params.append((mod, tuple(n for n in names if n)))
        elif kind == "EventDefinition":
            event = str(child.get("name") or "")
            if event:
                events.append(event)
        elif kind == "FunctionDefinition":
            func = _function(child, name, text)
            if func is not None:
                functions.append(func)
    if not name:
        return None
    if not (functions or state_vars or structs or enums or modifiers):
        # A unit the compiler emitted without its text reads as an empty
        # surface, and an empty surface *shadows* the real declaration in the
        # registry: ``Types`` came back with no enums, so every guard comparing
        # against one was refused. Refusing to emit it lets the lexer's surface
        # stand, which is the truthful record.
        return None
    file_index = _src(node.get("src"))[2]
    return ContractSurface(
        name=name,
        kind=str(node.get("contractKind") or "contract"),
        path=_path_for(paths or [], file_index, "<source>"),
        line=_line(text, node.get("src")),
        functions=tuple(functions),
        state_vars=tuple(state_vars),
        modifiers_defined=tuple(modifiers),
        bases=tuple(bases),
        state_types=tuple(state_types),
        state_inits=tuple(state_inits),
        structs=tuple(structs),
        enums=tuple(enums),
        events=tuple(events),
        pragma=pragma,
        file_constants=file_constants,
        modifier_bodies=tuple(modifier_bodies),
        modifier_params=tuple(modifier_params),
        imports=scan_imports(text),
    )


def surfaces_from_ast(
    ast: Any,
    sources: dict[str, str] | Iterable[str] | None = None,
    paths: Iterable[str] | None = None,
) -> tuple[ContractSurface, ...]:
    """Map one solc source-unit AST into contract surfaces.

    ``sources`` is the source text for every file index in ``src``. A mapping is
    ordered by path (the order solc uses); a sequence is used as supplied. An AST
    wrapped as ``{"AST": {...}}`` is unwrapped. A non-AST value returns ``()``.
    """
    if not isinstance(ast, dict):
        return ()
    if "AST" in ast and isinstance(ast["AST"], dict):
        ast = ast["AST"]
    nodes = ast.get("nodes")
    if not isinstance(nodes, list):
        return ()
    texts: Any = _source_list(sources)
    names: list[str] = ([paths] if isinstance(paths, str)
                        else [str(p) for p in paths]) if paths is not None else (
        [str(k) for k in sorted(sources)] if isinstance(sources, dict) else [])
    # A source-unit AST names its own file. Trust it over a caller-supplied
    # order: the ``src`` offsets are relative to this file, so resolving them
    # against another file's text silently empties every body.
    unit_path = str(ast.get("absolutePath") or "")
    if isinstance(sources, dict) and unit_path and unit_path in sources:
        # The text is this unit's own file; the *name* stays the caller's, which
        # is the tree-relative path the evidence and the control match on.
        texts = sources[unit_path]
        if paths is None:
            names = [unit_path]
    elif isinstance(sources, dict) and len(sources) == 1:
        texts = next(iter(sources.values()))
        names = names or ([unit_path] if unit_path else []) or [
            next(iter(sources))]
    pragma = ""
    for node in nodes:
        if (isinstance(node, dict)
                and node.get("nodeType") == "PragmaDirective"
                and node.get("name") == "solidity"):
            pragma = str(node.get("value") or "")
            break
    # ``uint256 constant PRECISION = 1e18;`` outside every contract is imported
    # by name, so an operation that reads it has no declaration in its own file.
    # Without the table the identifier audit marks every such operation
    # unmodelled: on a real tree that cost ``stake``/``withdraw``/``claim``.
    constants: list[tuple[str, str]] = []
    for node in nodes:
        if (not isinstance(node, dict)
                or node.get("nodeType") != "VariableDeclaration"
                or node.get("stateVariable")
                or not node.get("constant")):
            continue
        name = str(node.get("name") or "")
        value = node.get("value")
        if not name or not isinstance(value, dict) or not value.get("src"):
            continue
        text = _source_for(texts, _src(node.get("src"))[2])
        init = " ".join(_slice(text, value.get("src")).split())
        if init:
            constants.append((name, init))
    file_constants = tuple(constants)

    out: list[ContractSurface] = []
    for node in nodes:
        contract = _contract(node, texts, pragma, names, file_constants)
        if contract is not None:
            out.append(contract)
    if file_constants and not out:
        # A constants module (Solarity's ``Globals.sol``) declares no contract
        # but every importer reads its names. The lexer surfaces it too; without
        # the same surface the AST path could not resolve ``PRECISION``.
        path = (names[0] if isinstance(names, list) and names else
                str(ast.get("absolutePath") or "<file>"))
        out.append(ContractSurface(
            name=Path(path).stem or "<file>",
            kind="file",
            path=path,
            line=1,
            file_constants=file_constants,
            pragma=pragma,
        ))
    return tuple(out)


__all__ = ["surfaces_from_ast"]
