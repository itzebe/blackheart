"""A compiler-grade IR view of a Solidity source unit.

The lexer synthesiser is useful for a partial file. A real target has already
been parsed by ``solc``, and that AST carries the facts the lexer has to guess:
the exact statement structure, resolved types, internal call targets, modifiers
and inherited functions.

This module does not replace the certifier and it does not pretend an AST is an
executable semantics. It builds the missing middle layer: one IR per function,
one interprocedural call graph, and an honest list of the constructs that are
still outside the model. A function is ``representable`` only when every
statement in it has an IR node and every internal callee resolves. External
calls are represented as opaque edges, never as a silent no-op.
"""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Optional

from .ast_surface import _line, _src


SUPPORTED_STATEMENTS = frozenset({
    "Block", "UncheckedBlock", "ExpressionStatement", "VariableDeclarationStatement",
    "IfStatement", "ForStatement", "ReturnStatement", "ThrowStatement",
    "EmitStatement", "PlaceholderStatement", "Return",
})
UNSUPPORTED_STATEMENTS = {
    "WhileStatement": "while loop (unbounded)",
    "TryStatement": "try/catch",
    "InlineAssembly": "inline assembly",
    "Break": "break",
    "Continue": "continue",
}

#: Solidity builtins are calls in the AST but have no function body to resolve.
BUILTIN_CALLS = frozenset({
    "require", "assert", "revert", "keccak256", "sha256", "ripemd160",
    "ecrecover", "addmod", "mulmod", "selfdestruct", "type", "gasleft",
    "blockhash", "blobhash", "abi", "msg", "block", "tx",
})


@dataclass(frozen=True)
class IRCall:
    target: str
    kind: str          # internal | external | low_level | create
    line: int = 0
    resolved: bool = False

    def to_dict(self) -> dict:
        return {"target": self.target, "kind": self.kind, "line": self.line,
                "resolved": self.resolved}


@dataclass(frozen=True)
class IRStatement:
    kind: str
    text: str
    line: int
    calls: tuple[IRCall, ...] = ()
    writes: tuple[str, ...] = ()
    reads: tuple[str, ...] = ()
    representable: bool = True
    reason: str = ""

    def to_dict(self) -> dict:
        return {"kind": self.kind, "text": self.text, "line": self.line,
                "calls": [c.to_dict() for c in self.calls],
                "writes": list(self.writes), "reads": list(self.reads),
                "representable": self.representable, "reason": self.reason}


@dataclass
class IRFunction:
    contract: str
    name: str
    signature: str
    visibility: str
    mutability: str
    modifiers: tuple[str, ...] = ()
    statements: tuple[IRStatement, ...] = ()
    calls: tuple[IRCall, ...] = ()
    writes: tuple[str, ...] = ()
    reads: tuple[str, ...] = ()
    reachable: bool = True
    representable: bool = False
    reasons: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "contract": self.contract, "name": self.name,
            "signature": self.signature, "visibility": self.visibility,
            "mutability": self.mutability, "modifiers": list(self.modifiers),
            "reachable": self.reachable, "representable": self.representable,
            "reasons": list(self.reasons),
            "statements": [s.to_dict() for s in self.statements],
            "calls": [c.to_dict() for c in self.calls],
            "writes": list(self.writes), "reads": list(self.reads),
        }


@dataclass
class IRContract:
    name: str
    path: str = ""
    bases: tuple[str, ...] = ()
    state_vars: tuple[str, ...] = ()
    functions: tuple[IRFunction, ...] = ()

    def to_dict(self) -> dict:
        return {"name": self.name, "path": self.path, "bases": list(self.bases),
                "state_vars": list(self.state_vars),
                "functions": [f.to_dict() for f in self.functions]}


@dataclass
class IRProgram:
    contracts: tuple[IRContract, ...] = ()
    callgraph: dict[str, tuple[str, ...]] = field(default_factory=dict)
    notes: tuple[str, ...] = ()

    @property
    def functions(self) -> tuple[IRFunction, ...]:
        return tuple(f for c in self.contracts for f in c.functions)

    def summary(self) -> dict:
        funcs = self.functions
        reachable = [f for f in funcs if f.reachable]
        representable = [f for f in reachable if f.representable]
        return {
            "contracts": len(self.contracts),
            "functions": len(funcs),
            "reachable_functions": len(reachable),
            "representable_functions": len(representable),
            "unrepresentable_functions": len(reachable) - len(representable),
            "callgraph_edges": sum(len(v) for v in self.callgraph.values()),
            "complete": len(reachable) == len(representable),
        }

    def to_dict(self) -> dict:
        return {"summary": self.summary(),
                "contracts": [c.to_dict() for c in self.contracts],
                "callgraph": {k: list(v) for k, v in self.callgraph.items()},
                "notes": list(self.notes)}


def _text(sources: dict[str, str], src: Any) -> str:
    start, length, index = _src(src)
    text = sources.get(str(index), "")
    if not text:
        # A caller may provide a single source text without its index.
        text = next(iter(sources.values()), "")
    if length <= 0 or start < 0 or start >= len(text):
        return ""
    return text[start:start + length]


def _type_name(node: dict) -> str:
    desc = node.get("typeDescriptions") or {}
    return str(desc.get("typeString") or "") if isinstance(desc, dict) else ""


def _signature(node: dict) -> str:
    name = str(node.get("name") or node.get("kind") or "function")
    params = ((node.get("parameters") or {}).get("parameters") or [])
    return f"{name}({','.join(_type_name(p) for p in params if isinstance(p, dict))})"


def _call_from_node(node: dict, sources: dict[str, str]) -> Optional[IRCall]:
    expression = node.get("expression") or {}
    kind = str(node.get("kind") or "functionCall")
    if kind == "typeConversion":
        return None
    if kind in ("functionCall", "functionCallOptions"):
        target = ""
        call_kind = "external"
        if isinstance(expression, dict):
            etype = expression.get("nodeType")
            if etype == "Identifier":
                target = str(expression.get("name") or "")
                call_kind = "internal"
            elif etype == "MemberAccess":
                target = str(expression.get("memberName") or "")
                call_kind = "external"
            elif etype == "FunctionCallOptions":
                inner = expression.get("expression") or {}
                target = str(inner.get("name") or inner.get("memberName") or "")
                call_kind = "external" if inner.get("nodeType") == "MemberAccess" else "internal"
        if target:
            return IRCall(target=target, kind=call_kind,
                          line=_line(next(iter(sources.values()), ""), node.get("src")))
    if kind == "functionCall" and isinstance(expression, dict):
        if expression.get("nodeType") == "NewExpression":
            return IRCall(target=str((expression.get("typeName") or {}).get("name") or "new"),
                          kind="create", line=0)
    return None


def _collect_expr(node: Any, sources: dict[str, str], calls: list[IRCall],
                  writes: list[str], reads: list[str]) -> None:
    if isinstance(node, list):
        for item in node:
            _collect_expr(item, sources, calls, writes, reads)
        return
    if not isinstance(node, dict):
        return
    kind = node.get("nodeType")
    if kind == "FunctionCall":
        call = _call_from_node(node, sources)
        if call is not None:
            calls.append(call)
    elif kind == "Assignment":
        left = node.get("leftHandSide") or {}
        name = str(left.get("name") or "")
        if not name and left.get("nodeType") == "IndexAccess":
            base = left.get("baseExpression") or {}
            name = str(base.get("name") or "")
        if name:
            writes.append(name)
    elif kind == "Identifier":
        name = str(node.get("name") or "")
        if name:
            reads.append(name)
    elif kind == "MemberAccess":
        name = str(node.get("memberName") or "")
        if name:
            reads.append(name)
    for key, value in node.items():
        if key in ("src", "id", "typeDescriptions", "typeName"):
            continue
        if isinstance(value, (dict, list)):
            _collect_expr(value, sources, calls, writes, reads)


def _walk(node: Any, sources: dict[str, str], out: list[IRStatement]) -> bool:
    """Walk one AST statement. Return whether every child is representable."""
    if not isinstance(node, dict):
        return False
    kind = str(node.get("nodeType") or "")
    text = _text(sources, node.get("src")).strip()
    line = _line(next(iter(sources.values()), ""), node.get("src"))
    if kind in ("Block", "UncheckedBlock"):
        ok = True
        for child in node.get("statements") or []:
            ok = _walk(child, sources, out) and ok
        return ok
    if kind == "IfStatement":
        calls: list[IRCall] = []
        writes: list[str] = []
        reads: list[str] = []
        _collect_expr(node.get("condition") or {}, sources, calls, writes, reads)
        ok = _walk(node.get("trueBody"), sources, out)
        if node.get("falseBody") is not None:
            ok = _walk(node.get("falseBody"), sources, out) and ok
        out.append(IRStatement(kind, text, line, tuple(calls), tuple(dict.fromkeys(writes)),
                               tuple(dict.fromkeys(reads)), ok,
                               "" if ok else "if branch contains an unrepresentable statement"))
        return ok
    if kind == "ForStatement":
        body = node.get("body")
        ok = _walk(body, sources, out) if isinstance(body, dict) else False
        out.append(IRStatement(kind, text, line, (), (), (), ok,
                               "" if ok else "for body contains an unrepresentable statement"))
        return ok
    if kind in UNSUPPORTED_STATEMENTS:
        out.append(IRStatement(kind, text, line, (), (), (), False,
                               UNSUPPORTED_STATEMENTS[kind]))
        return False
    calls = []
    writes = []
    reads = []
    _collect_expr(node, sources, calls, writes, reads)
    # A call is representable when its target is an internal function that the
    # program can resolve. External calls stay opaque but are still represented.
    representable = kind in SUPPORTED_STATEMENTS
    reason = "" if representable else f"unsupported statement: {kind}"
    out.append(IRStatement(kind, text, line, tuple(calls),
                           tuple(dict.fromkeys(writes)), tuple(dict.fromkeys(reads)),
                           representable, reason))
    return representable


def _function(node: dict, contract: str, sources: dict[str, str]) -> IRFunction:
    name = str(node.get("name") or node.get("kind") or "function")
    modifiers = tuple(
        str((m.get("modifierName") or {}).get("name") or "")
        for m in (node.get("modifiers") or []) if isinstance(m, dict)
    )
    statements: list[IRStatement] = []
    body = node.get("body")
    if isinstance(body, dict):
        _walk(body, sources, statements)
    else:
        statements.append(IRStatement("MissingBody", "", 0, (), (), (), False,
                                      "function body has no statement nodes"))
    calls = tuple(c for s in statements for c in s.calls)
    writes = tuple(dict.fromkeys(w for s in statements for w in s.writes))
    reads = tuple(dict.fromkeys(r for s in statements for r in s.reads))
    reasons = tuple(dict.fromkeys(s.reason for s in statements if s.reason))
    representable = isinstance(body, dict) and all(s.representable for s in statements)
    return IRFunction(
        contract=contract, name=name, signature=_signature(node),
        visibility=str(node.get("visibility") or "public"),
        mutability=str(node.get("stateMutability") or "nonpayable"),
        modifiers=tuple(m for m in modifiers if m), statements=tuple(statements),
        calls=calls, writes=writes, reads=reads, representable=representable,
        reasons=reasons,
    )


def _contract(node: dict, sources: dict[str, str]) -> IRContract:
    name = str(node.get("name") or "")
    path = str(node.get("absolutePath") or "")
    bases = tuple(
        str((b.get("baseName") or {}).get("name") or "")
        for b in (node.get("baseContracts") or []) if isinstance(b, dict)
    )
    state_vars = tuple(
        str(c.get("name") or "") for c in (node.get("nodes") or [])
        if isinstance(c, dict) and c.get("nodeType") == "VariableDeclaration"
        and c.get("stateVariable")
    )
    functions = tuple(
        _function(c, name, sources) for c in (node.get("nodes") or [])
        if isinstance(c, dict) and c.get("nodeType") == "FunctionDefinition"
    )
    return IRContract(name=name, path=path, bases=tuple(b for b in bases if b),
                      state_vars=tuple(v for v in state_vars if v),
                      functions=functions)


def build_ir(ast: Any, sources: dict[str, str] | Iterable[str]) -> IRProgram:
    """Build the IR from a solc source-unit AST.

    ``sources`` is keyed by the AST's source index (``"0"``, ``"1"``) or is a
    single source text. The function never guesses a missing source slice: a
    function with no resolvable body is ``representable=False`` with a reason.
    """
    if not isinstance(ast, dict):
        raise ValueError("an AST object is required")
    if "AST" in ast and isinstance(ast["AST"], dict):
        ast = ast["AST"]
    if isinstance(sources, str):
        source_map = {"0": sources}
    elif isinstance(sources, dict):
        source_map = {str(k): str(v) for k, v in sources.items()}
    else:
        source_map = {str(i): str(v) for i, v in enumerate(sources)}
    contracts = tuple(
        _contract(n, source_map) for n in (ast.get("nodes") or [])
        if isinstance(n, dict) and n.get("nodeType") == "ContractDefinition"
    )
    # Internal call resolution and reachability.
    by_name: dict[str, list[IRFunction]] = {}
    for c in contracts:
        for f in c.functions:
            by_name.setdefault(f.name, []).append(f)
    resolved: list[IRContract] = []
    callgraph: dict[str, tuple[str, ...]] = {}
    for c in contracts:
        funcs: list[IRFunction] = []
        for f in c.functions:
            edges: list[str] = []
            reasons = list(f.reasons)
            for call in f.calls:
                if call.kind == "internal" and call.target not in BUILTIN_CALLS:
                    targets = by_name.get(call.target, [])
                    if targets:
                        edges.append(f"{targets[0].contract}.{targets[0].signature}")
                    else:
                        reasons.append(f"internal call {call.target!r} has no resolved body")
            callgraph[f"{c.name}.{f.signature}"] = tuple(edges)
            representable = f.representable and not any(
                r.startswith("internal call ") for r in reasons)
            funcs.append(IRFunction(
                contract=f.contract, name=f.name, signature=f.signature,
                visibility=f.visibility, mutability=f.mutability,
                modifiers=f.modifiers, statements=f.statements, calls=f.calls,
                writes=f.writes, reads=f.reads, representable=representable,
                reasons=tuple(dict.fromkeys(reasons)),
            ))
        resolved.append(IRContract(name=c.name, path=c.path, bases=c.bases,
                                   state_vars=c.state_vars, functions=tuple(funcs)))
    # Reachability from externally callable functions, following internal edges.
    reachable: set[str] = set()
    stack: list[str] = []
    for c in resolved:
        for f in c.functions:
            if f.visibility in ("public", "external") and not f.name.startswith("_"):
                key = f"{c.name}.{f.signature}"
                reachable.add(key)
                stack.append(key)
    while stack:
        key = stack.pop()
        for edge in callgraph.get(key, ()):
            if edge not in reachable:
                reachable.add(edge)
                stack.append(edge)
    final_contracts: list[IRContract] = []
    for c in resolved:
        funcs = []
        for f in c.functions:
            key = f"{c.name}.{f.signature}"
            funcs.append(IRFunction(
                contract=f.contract, name=f.name, signature=f.signature,
                visibility=f.visibility, mutability=f.mutability,
                modifiers=f.modifiers, statements=f.statements, calls=f.calls,
                writes=f.writes, reads=f.reads, reachable=key in reachable,
                representable=f.representable, reasons=f.reasons,
            ))
        final_contracts.append(IRContract(name=c.name, path=c.path, bases=c.bases,
                                          state_vars=c.state_vars,
                                          functions=tuple(funcs)))
    notes: list[str] = []
    if not final_contracts:
        notes.append("no ContractDefinition nodes in the AST")
    return IRProgram(contracts=tuple(final_contracts), callgraph=callgraph,
                     notes=tuple(notes))


def load_ast(path: str | Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def compile_ast(path: str | Path, *, solc: str = "solc",
                include_paths: Iterable[str] = (), remappings: Iterable[str] = ()
                ) -> tuple[dict, dict[str, str]]:
    """Compile one source file to a source-unit AST.

    The caller must have a compiler. This helper does not silently fall back to
    a lexer: a failed compile raises, so the caller can report ``BLOCKED``.
    """
    target = Path(path)
    cmd = [solc, "--ast-compact-json", str(target)]
    for include in include_paths:
        cmd += ["--include-path", str(include)]
    for remap in remappings:
        cmd += [remap]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or proc.stdout or "solc failed")[:2000])
    raw = proc.stdout or ""
    # ``--ast-compact-json`` prefixes a human-readable header and separates
    # source units with banners. The first JSON object is the source unit; take
    # from the first brace to the matching end rather than assuming pure JSON.
    start = raw.find("{")
    if start < 0:
        raise RuntimeError("solc returned no JSON AST")
    decoder = json.JSONDecoder()
    payload, _end = decoder.raw_decode(raw[start:])
    if isinstance(payload, dict) and isinstance(payload.get("sources"), dict):
        sources = payload["sources"]
        first: object = next(iter(sources.values()), {})
        ast = first.get("ast") if isinstance(first, dict) else None
        source_map = {}
        for index, value in enumerate(sources.values()):
            content = value.get("content") if isinstance(value, dict) else ""
            source_map[str(index)] = content or ""
        if isinstance(ast, dict):
            return ast, source_map
    # A bare source-unit AST (older solc shapes).
    if isinstance(payload, dict) and payload.get("nodeType") == "SourceUnit":
        text = target.read_text(encoding="utf-8", errors="replace")
        return payload, {"0": text}
    raise RuntimeError("solc returned no source-unit AST")


__all__ = [
    "IRCall", "IRStatement", "IRFunction", "IRContract", "IRProgram",
    "build_ir", "load_ast", "compile_ast",
]
