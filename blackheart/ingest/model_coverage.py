"""A ledger of what the executable model actually covers.

The statement-subset interpreter is deliberately honest at *runtime*: an
unmodelled call aborts the path and is recorded. That is not enough for a clean
verdict, because a target can contain a reachable function the alphabet never
included. The search would then be complete over its model while saying nothing
about the target.

This module makes that gap explicit before a search runs. Every function,
statement, call edge and function-level path is classified as:

``MODELLED``
    The model represents it and a search can exercise it.
``UNMODELLED``
    It is reachable but outside the model, with a reason and ``file:line``.
``UNREACHABLE``
    It is not reachable from an external entry point, so its absence from the
    model does not weaken a clean result.
``EXTERNAL``
    An external call that a single-contract model cannot apply. A protocol
    composition can resolve it; until then it is a named gap.

A ledger with any reachable ``UNMODELLED``/``EXTERNAL`` item is **incomplete**.
Callers must report ``INCOMPLETE``, never ``CLEAN`` or ``NO_FINDINGS``.
"""

from __future__ import annotations

import hashlib
import json
import re
from functools import lru_cache
from collections import Counter
from dataclasses import dataclass, replace
from typing import Any, Iterable, Mapping, Optional

from .solidity import ContractSurface, FunctionSurface, strip_noise
from .callgraph import declared_receiver_type, _split_cast, _param_types
from .model_gap import CONSTRUCT_BLINDS, classify_statement, unknown_identifier
from .synthesize import (_actor_chosen_slots, is_native_transfer,
                         is_value_only_call)

MODELLED = "MODELLED"
UNMODELLED = "UNMODELLED"
UNREACHABLE = "UNREACHABLE"
EXTERNAL = "EXTERNAL"
#: The receiver's declared type is a contract in the same tree: a single-contract
#: ledger cannot move the callee's state, but the protocol composition can, so
#: the edge is resolvable rather than unknown.
LINKED = "LINKED"

#: Names that look like calls but are Solidity syntax, builtins or type casts.
_NON_CALLS = frozenset({
    "if", "else", "for", "while", "do", "return", "returns", "emit", "revert",
    "require", "assert", "new", "delete", "type", "abi", "address", "payable",
    "string", "bytes", "uint", "uint8", "uint16", "uint32", "uint64", "uint128",
    "uint256", "int", "int8", "int16", "int32", "int64", "int128", "int256",
    "bool", "byte", "mapping", "function", "constructor", "modifier", "event",
    "error", "struct", "enum", "contract", "interface", "library", "using",
    "unchecked", "assembly", "try", "catch", "super", "this",
})

_BARE_CALL = re.compile(r"(?<![\w.])([A-Za-z_]\w*)\s*\(")


@dataclass(frozen=True)
class StatementCoverage:
    contract: str
    function: str
    path: str
    line: int
    statement: str
    status: str
    reason: str = ""

    def to_dict(self) -> dict:
        return {
            "contract": self.contract,
            "function": self.function,
            "path": self.path,
            "line": self.line,
            "statement": self.statement,
            "status": self.status,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class FunctionCoverage:
    contract: str
    name: str
    signature: str
    path: str
    line: int
    visibility: str
    reachable: bool
    status: str
    reason: str = ""
    modelled_statements: int = 0

    def to_dict(self) -> dict:
        return {
            "contract": self.contract,
            "name": self.name,
            "signature": self.signature,
            "path": self.path,
            "line": self.line,
            "visibility": self.visibility,
            "reachable": self.reachable,
            "status": self.status,
            "reason": self.reason,
            "modelled_statements": self.modelled_statements,
        }


@dataclass(frozen=True)
class CallEdgeCoverage:
    caller: str
    caller_op: str
    callee: str
    callee_op: str
    status: str
    reachable: bool = True
    reason: str = ""
    evidence: str = ""
    kind: str = ""

    def to_dict(self) -> dict:
        return {
            "caller": self.caller,
            "caller_op": self.caller_op,
            "callee": self.callee,
            "callee_op": self.callee_op,
            "status": self.status,
            "reachable": self.reachable,
            "reason": self.reason,
            "evidence": self.evidence,
            "kind": self.kind,
        }


@dataclass(frozen=True)
class PathCoverage:
    contract: str
    function: str
    path: str
    line: int
    status: str
    reason: str = ""
    branches: int = 0
    guards: int = 0

    def to_dict(self) -> dict:
        return {
            "contract": self.contract,
            "function": self.function,
            "path": self.path,
            "line": self.line,
            "status": self.status,
            "reason": self.reason,
            "branches": self.branches,
            "guards": self.guards,
        }


@dataclass(frozen=True)
class CreationCoverage:
    """An in-tree ``new T(...)`` and whether the model applied its constructor.

    A creation whose arguments or argument-derived slots the model cannot resolve
    leaves the child's state unknown; reporting it ``UNMODELLED`` at ``file:line``
    is what stops that unknown from being read as a zero and the target as clean.
    """

    contract: str
    function: str
    path: str
    line: int
    child_type: str
    marker: str
    statement: str
    status: str
    reason: str = ""

    def to_dict(self) -> dict:
        return {
            "contract": self.contract,
            "function": self.function,
            "path": self.path,
            "line": self.line,
            "child_type": self.child_type,
            "marker": self.marker,
            "statement": self.statement,
            "status": self.status,
            "reason": self.reason,
        }


@dataclass
class ModelCoverage:
    contracts: tuple[str, ...] = ()
    functions: tuple[FunctionCoverage, ...] = ()
    statements: tuple[StatementCoverage, ...] = ()
    call_edges: tuple[CallEdgeCoverage, ...] = ()
    paths: tuple[PathCoverage, ...] = ()
    creations: tuple[CreationCoverage, ...] = ()
    notes: tuple[str, ...] = ()
    available: bool = True

    @property
    def complete(self) -> bool:
        return self.available and not self.gaps

    @property
    def gaps(self) -> list[dict]:
        out: list[dict] = []
        for f in self.functions:
            if f.reachable and f.status != MODELLED:
                out.append({"kind": "function", **f.to_dict()})
        reachable_fns = {(f.contract, f.name) for f in self.functions if f.reachable}
        for s in self.statements:
            # A statement in an unreachable function is not a gap: an unprivileged
            # actor cannot reach the function, so its body is not missing coverage.
            if s.status == UNMODELLED and (s.contract, s.function) in reachable_fns:
                out.append({"kind": "statement", **s.to_dict()})
        for e in self.call_edges:
            if e.reachable and e.status != MODELLED:
                out.append({"kind": "call_edge", **e.to_dict()})
        for c in self.creations:
            if c.status != MODELLED:
                out.append({"kind": "creation", **c.to_dict()})
        return out

    @property
    def gap_summary(self) -> list[dict]:
        """The gaps as a ranked work list -- what to model next, not how many.

        A count is not actionable: every statement gap is classified into the
        construct it uses (and, when the model could not bind a symbol, into the
        symbol itself), so 38 statements read as four things to model rather
        than 38 unknowns. A call edge is grouped by its own reason.
        """
        groups: dict[tuple[str, str], dict] = {}
        for gap in self.gaps:
            kind = str(gap.get("kind", ""))
            if kind == "statement":
                text = str(gap.get("statement", ""))
                construct = classify_statement(text)
                symbol = unknown_identifier(text)
                if construct == "unknown-identifier" and symbol:
                    construct = f"{construct}:{symbol}"
            else:
                # A function gap and its statement gap are the same cause; the
                # kind prefix keeps them distinct without merging the counts.
                construct = f"{kind}: {gap.get('reason') or kind}"
            key = (kind, construct)
            row = groups.setdefault(key, {
                "kind": kind,
                "construct": construct,
                "gaps": 0,
                "example": "",
                "blinds": list(CONSTRUCT_BLINDS.get(construct.split(":")[0], ())),
            })
            row["gaps"] += 1
            if not row["example"]:
                row["example"] = (
                    f"{gap.get('path', '')}:{gap.get('line', '')}"
                    if gap.get("path") else
                    str(gap.get("evidence") or gap.get("callee_op")
                        or gap.get("name") or "")
                )
        return sorted(groups.values(), key=lambda r: (-r["gaps"], r["construct"]))

    @property
    def summary(self) -> dict:
        reachable = [f for f in self.functions if f.reachable]
        return {
            "contracts": len(self.contracts),
            "functions": len(self.functions),
            "reachable_functions": len(reachable),
            "modelled_functions": sum(1 for f in reachable if f.status == MODELLED),
            "unmodelled_functions": sum(1 for f in reachable if f.status == UNMODELLED),
            "unreachable_functions": sum(1 for f in self.functions if not f.reachable),
            "statements": len(self.statements),
            "unmodelled_statements": sum(1 for s in self.statements
                                          if s.status != MODELLED),
            "call_edges": len(self.call_edges),
            "unmodelled_call_edges": sum(1 for e in self.call_edges
                                         if e.reachable and e.status != MODELLED),
            "creations": len(self.creations),
            "unmodelled_creations": sum(1 for c in self.creations
                                        if c.status != MODELLED),
            "gaps": len(self.gaps),
        }

    @property
    def fingerprint(self) -> str:
        payload = {
            "contracts": list(self.contracts),
            "functions": [f.to_dict() for f in self.functions],
            "statements": [s.to_dict() for s in self.statements],
            "call_edges": [e.to_dict() for e in self.call_edges],
            "paths": [p.to_dict() for p in self.paths],
            "creations": [c.to_dict() for c in self.creations],
        }
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
        ).hexdigest()[:16]

    def block_message(self) -> str:
        gaps = self.gaps
        if not gaps:
            return ""
        first = gaps[0]
        where = f"{first.get('path', '')}:{first.get('line', '')}"
        what = (first.get("statement") or first.get("callee_op")
                or first.get("name") or "unknown")
        message = (f"model coverage incomplete: {len(gaps)} reachable gap(s); "
                   f"first at {where} ({first.get('kind')}: {what})")
        top = self.gap_summary[:3]
        if top:
            message += "; next to model: " + ", ".join(
                f"{row['gaps']}x {row['construct']}" for row in top)
        return message

    def to_dict(self) -> dict:
        return {
            "available": self.available,
            "complete": self.complete,
            "fingerprint": self.fingerprint,
            "summary": self.summary,
            "contracts": list(self.contracts),
            "functions": [f.to_dict() for f in self.functions],
            "statements": [s.to_dict() for s in self.statements],
            "call_edges": [e.to_dict() for e in self.call_edges],
            "paths": [p.to_dict() for p in self.paths],
            "creations": [c.to_dict() for c in self.creations],
            "gaps": self.gaps,
            "gap_summary": self.gap_summary,
            "notes": list(self.notes),
        }

    @classmethod
    def from_dict(cls, payload: dict) -> "ModelCoverage":
        if not payload:
            return cls(available=False)
        notes = payload.get("notes") or ()
        if isinstance(notes, str):
            notes = (notes,)
        return cls(
            contracts=tuple(payload.get("contracts") or ()),
            functions=tuple(FunctionCoverage(**f) for f in payload.get("functions") or ()),
            statements=tuple(StatementCoverage(**s) for s in payload.get("statements") or ()),
            call_edges=tuple(CallEdgeCoverage(**e) for e in payload.get("call_edges") or ()),
            paths=tuple(PathCoverage(**p) for p in payload.get("paths") or ()),
            creations=tuple(CreationCoverage(**c) for c in payload.get("creations") or ()),
            notes=tuple(notes),
            available=bool(payload.get("available", True)),
        )


def _has_body(surface: ContractSurface) -> bool:
    return any(f.body and not f.declaration_only for f in surface.functions)


def receiver_contracts(contract: ContractSurface,
                       tree: Mapping[str, ContractSurface] = {}) -> dict[str, str]:
    """State variable -> contract name, when the declared type is in the tree.

    This is the only honest way a single-contract ledger can name what an
    external call reaches: the variable's declared type, not a guess from the
    call text. A declaration-only target (an interface, an abstract stub) is not
    a link: a composition has no body to compose, so it stays an unresolved call.
    """
    out: dict[str, str] = {}
    seen: set[str] = set()

    def visit(surface: ContractSurface) -> None:
        if surface.name in seen:
            return
        seen.add(surface.name)
        # Inherited state is state: a contract that declares nothing itself and
        # inherits every variable (the DAO is one) had an empty map, so every
        # call through an inherited contract-typed variable read as unresolved.
        for base in getattr(surface, "bases", ()) or ():
            base_name = _bare_type(base)
            if base_name in tree and base_name != contract.name:
                visit(tree[base_name])
        for var, type_name in surface.state_types:
            # A surface may record the type as the source spells it
            # (``contract SolvencyToken``); the tree is keyed by the bare name.
            name = _bare_type(type_name)
            if name in tree and name != contract.name and _has_body(tree[name]):
                out.setdefault(var, name)

    visit(contract)
    for var, type_name in contract.state_types:
        name = _bare_type(type_name)
        if name in tree and name != contract.name and _has_body(tree[name]):
            out[var] = name
    return out


def _path_contract(receiver: str, contract: ContractSurface,
                   tree: Mapping[str, ContractSurface]) -> str:
    """The in-tree contract a receiver path names, or ``""``.

    A bare state variable is the common case; a struct field, an array element
    and a nested path (``proposals[i].splitData[0].newDAO``) are resolved the
    same way, through the declared types the scanner recorded.
    """
    declared = declared_receiver_type(receiver, contract, tree)
    if not declared:
        return ""
    surface = tree.get(declared)
    if surface is not None and _has_body(surface):
        return declared
    return ""


_TYPE_PREFIXES = ("contract ", "interface ", "library ", "abstract contract ")


def _bare_type(type_name: str) -> str:
    text = str(type_name or "").strip()
    for prefix in _TYPE_PREFIXES:
        if text.startswith(prefix):
            text = text[len(prefix):]
            break
    return text.split("[", 1)[0].strip()


def _statement_line(func: FunctionSurface, statement: str) -> int:
    body = func.body or ""
    idx = body.find(statement) if statement else -1
    return func.line + (body[:idx].count("\n") if idx >= 0 else 0)


def _internal_calls(func: FunctionSurface, names: set[str]) -> set[str]:
    body = strip_noise(func.body or "")
    found: set[str] = set()
    for match in _BARE_CALL.finditer(body):
        name = match.group(1)
        if name in names and name not in _NON_CALLS:
            found.add(name)
    return found


def _reachable_internal(contract: ContractSurface) -> set[str]:
    """Names of internal functions reachable from an external entry point."""
    names = {f.name for f in contract.functions if not f.is_constructor}
    external = {f.name for f in contract.functions
                if f.externally_callable and not f.declaration_only}
    edges: dict[str, set[str]] = {}
    for f in contract.functions:
        edges[f.name] = _internal_calls(f, names)
    reached = set(external)
    work = list(external)
    while work:
        name = work.pop()
        for callee in edges.get(name, set()):
            if callee not in reached:
                reached.add(callee)
                work.append(callee)
    return reached


def _helper_named(name: str, functions) -> Optional[Any]:
    """The helper a bare call names, allowing the overload-suffixed spelling.

    An overloaded helper is modelled as ``name__type_type`` (one body per
    overload); the ledger reads the call site from the original source, where the
    name carries no suffix.
    """
    for func in functions:
        if func.name == name:
            return func
    for func in functions:
        if func.name.startswith(name + "__"):
            return func
    return None


def _delegate_target(caller: str, tree: Mapping[str, ContractSurface]) -> str:
    """The contract a proxy delegates to, by the slot it stores it in.

    A proxy stores its implementation in a slot named for it
    (``comptrollerImplementation`` -> ``Comptroller``). The stem, with the
    ``pending``/``implementation``/``impl``/``address`` markers stripped, must
    equal exactly one contract's name in the tree. No match, or several, returns
    "" so the delegatecall stays a gap -- never a guessed target.
    """
    seen: set[str] = set()
    stack = [caller]
    while stack:
        cur = stack.pop()
        if cur in seen or cur not in tree:
            continue
        seen.add(cur)
        surface = tree[cur]
        for var in surface.state_vars:
            stem = var.lower()
            for token in ("pending", "implementation", "impl", "address"):
                stem = stem.replace(token, "")
            if not stem:
                continue
            matches = sorted(n for n in tree
                             if n != caller and n.lower() == stem)
            if len(matches) == 1:
                return matches[0]
        stack.extend(surface.bases)
    return ""


#: ``delegatecall(abi.encodeWithSignature("setValue(uint256)", ...))``.
_ENCODE_SIGNATURE_RE = re.compile(
    r"encodeWithSignature\s*\(\s*\"\s*(?P<name>[A-Za-z_]\w*)\s*\((?P<types>[^)]*)\)")
#: ``delegatecall(abi.encodeWithSelector(0x12345678, ...))``.
_ENCODE_SELECTOR_RE = re.compile(
    r"encodeWithSelector\s*\(\s*(?P<selector>0x[0-9a-fA-F]{8})")
#: ``delegatecall(abi.encodeCall(Logic.setValue, (v)))`` -- the modern spelling,
#: and the one that names its target outright. The scanner blanks string
#: literals but never identifiers, so this resolves on both fronts.
_ENCODE_CALL_RE = re.compile(
    r"encodeCall\s*\(\s*(?P<target>[A-Za-z_]\w*)\s*\.\s*(?P<name>[A-Za-z_]\w*)")


def _delegate_by_interface(caller: str,
                           tree: Mapping[str, ContractSurface]) -> str:
    """The contract a proxy's delegatecall can only be aimed at, by calldata.

    A proxy stores its implementation as an ``address``, so the slot's *name*
    names nothing. The calldata does: ``encodeWithSignature("setValue(uint256)")``
    is the entry point the delegate must expose. Exactly one contract in the
    tree declaring that entry point resolves; several or none stays a gap, so a
    guessed target is never invented.
    """
    surface = tree.get(caller)
    if surface is None:
        return ""
    wanted: set[str] = set()
    selectors: set[str] = set()
    named: set[str] = set()
    for func in surface.functions:
        body = func.body or ""
        if "delegatecall" not in body:
            continue
        for match in _ENCODE_SIGNATURE_RE.finditer(body):
            wanted.add(match.group("name"))
        for match in _ENCODE_SELECTOR_RE.finditer(body):
            selectors.add(match.group("selector").lower())
        for match in _ENCODE_CALL_RE.finditer(body):
            target, name = match.group("target"), match.group("name")
            if target in tree and target != caller:
                named.add(target)
            else:
                wanted.add(name)
    if len(named) == 1:
        return named.pop()
    if not wanted and not selectors:
        return ""
    candidates: set[str] = set()
    for name, other in tree.items():
        if name == caller:
            continue
        for func in other.functions:
            if func.name in wanted:
                candidates.add(name)
                continue
            selector = getattr(func, "selector", "") or ""
            if selectors and selector and selector.lower() in selectors:
                candidates.add(name)
    return candidates.pop() if len(candidates) == 1 else ""


def _coverage_for_contract(
    contract: ContractSurface,
    report: Any,
    target: Optional[Any],
    tree: Mapping[str, ContractSurface] = {},
) -> ModelCoverage:
    op_models = {}
    if target is not None and hasattr(target, "op_models"):
        op_models = {m.name: m for m in target.op_models()}
    # A helper the synthesizer built a model for is resolved by ``apply_ordered``:
    # its effects run at the call point, so the caller is not a gap. This holds
    # for a state-changing helper too -- ``apply_ordered`` inlines it faithfully
    # (the DAO's ``withdrawRewardFor`` must run inside ``splitDAO``'s frame
    # before the balance is zeroed). Only an *unmodelled* helper stays a gap.
    helper_surfaces = {f.name: f for f in contract.functions}
    helpers = getattr(target, "_helpers", None) or {}
    # The synthesizer renames an overloaded helper to ``name__type_type`` so each
    # overload keeps its own body, while a call site is read here from the
    # original source, where the name is still bare. Both spellings resolve to
    # the same helper, or every overloaded helper read as a gap.
    # An *effect-free* helper (a ``pure`` library written in assembly) applies no
    # state change at all, so it too is resolved: its return value is a bounded
    # opaque input, and the caller is not a gap.
    no_effect: frozenset[str] = getattr(target, "_no_effect", frozenset())
    resolved_helpers: set[str] = set()
    for name, model in helpers.items():
        if not getattr(model, "modelled", False) and name not in no_effect:
            continue
        resolved_helpers.add(name)
        if name not in helper_surfaces:
            base = next((known for known in sorted(helper_surfaces, key=len,
                                                   reverse=True)
                         if name.startswith(known + "__")), "")
            if base:
                resolved_helpers.add(base)
    reachable_internal = _reachable_internal(contract)
    receivers = receiver_contracts(contract, tree)
    function_cov: list[FunctionCoverage] = []
    statement_cov: list[StatementCoverage] = []
    edge_cov: list[CallEdgeCoverage] = []
    path_cov: list[PathCoverage] = []
    notes: list[str] = []

    # Internal call edges first, so a function that calls a non-operation helper
    # is marked unmodelled even when the statement parser accepted the call.
    internal_targets: dict[str, set[str]] = {}
    callable_names = {f.name for f in contract.functions if not f.is_constructor}
    for func in contract.functions:
        internal_targets[func.name] = _internal_calls(func, callable_names)

    # A public state variable's getter is generated by the compiler: the
    # surface carries it as a declaration, but it has no body to model and
    # reads state the model already exposes. Counting it as a gap made every
    # upgradeable contract permanently INCOMPLETE (``distributor()``,
    # ``isMigrationOver()`` ... were reported as "interface declaration has no
    # body", with the path of an unrelated interface).
    getters = set(contract.state_vars)
    for base in contract.bases:
        base_surface = tree.get(base)
        if base_surface is not None:
            getters.update(base_surface.state_vars)
    # The contract's own inheritance closure first: a modifier declared in a
    # base (``onlyOwner`` from ``OwnableUpgradeable``) or an authority the
    # subclass overrides (``_authorizeUpgrade``) resolves there, and that is the
    # code the deployed contract actually runs.
    contexts = ([_inheritance_closure(contract, tree)] if tree else []) + \
        (_derived_contexts(contract, tree) if tree else [])

    # A pre-0.6 interface is written as ``contract X { function f(); }``: a
    # declaration with no body anywhere in it. It carries no code, so its
    # declarations describe an API rather than leave a gap -- the same reading
    # ``kind == "interface"`` already gets. Without this, every contract that
    # implements the old idiom (USDT's ``ERC20Basic``) is permanently
    # INCOMPLETE and can never be certified.
    is_declaration_source = (
        contract.kind == "interface"
        or contract.kind.startswith("abstract")
        or (bool(contract.functions)
            and all(f.declaration_only for f in contract.functions)))
    implemented_here = {f.name for f in contract.functions
                        if not f.declaration_only}

    for func in contract.functions:
        model = op_models.get(func.name)
        reachable = func.externally_callable or func.name in reachable_internal
        status = MODELLED
        reason = ""
        modelled_statements = 0
        if func.externally_callable:
            if func.declaration_only and func.name in getters:
                status, reason = MODELLED, (
                    "compiler-generated getter for a public state variable: "
                    "a read, not a body")
            elif func.declaration_only:
                # An interface/abstract declaration is an API description, not
                # executable code. Counting every declaration as a reachable gap
                # made an interface-only file permanently INCOMPLETE; a concrete
                # implementation in the same tree is measured separately.
                if is_declaration_source:
                    reachable = False
                    status, reason = UNREACHABLE, (
                        "interface declaration has no body; no implementation is "
                        "present in this surface")
                elif func.name in implemented_here:
                    # A concrete contract that inherits an interface declares the
                    # signature a second time at the base's line. The body that
                    # runs is this surface's own implementation, measured on its
                    # own entry; the inherited declaration is not a gap.
                    reachable = False
                    status, reason = UNREACHABLE, (
                        "the declaration is implemented in this same surface; the "
                        "implementation is measured on its own entry")
                else:
                    status, reason = UNMODELLED, "interface declaration has no body"
            elif not func.state_changing:
                # A view/pure function cannot change state, so it is outside the
                # state-space search. Its body is a read, not a missing effect.
                status = MODELLED
                reason = ("read-only function: it cannot change state and is not "
                          "part of the state search")
            elif model is None:
                status, reason = UNMODELLED, "no executable operation was synthesized"
            elif not model.modelled:
                guard = _guarded_unreachable(model, contract, func, contexts)
                if guard is not None:
                    slot, where, blocker = guard
                    if not blocker:
                        reachable = False
                        status, reason = UNREACHABLE, (
                            f"`msg.sender == {slot}` guard"
                            + (f", declared in {where} where the code runs"
                               if where else "")
                            + " that no reachable function can satisfy; the "
                            "unmodelled body is unreachable for an unprivileged actor")
                    else:
                        status, reason = UNMODELLED, (
                            f"`msg.sender == {slot}` guard does not exclude an "
                            f"unprivileged actor: {blocker} writes `{slot}` without "
                            "one, so the guard depends on a state the model cannot "
                            "assume")
                else:
                    status, reason = UNMODELLED, "the statement parser rejected at least one statement"
            else:
                modelled_statements = len(model.effects) + len(model.calls)
        elif reachable:
            if getattr(func, "declaration_only", False):
                # A body-less internal declaration is an abstract base's virtual
                # override point: a concrete contract cannot carry one, so the
                # base is never deployed and a concrete subclass's override is
                # where the code runs. Not a gap in the base.
                reachable = False
                status, reason = UNREACHABLE, (
                    "abstract virtual declaration with no body; a concrete "
                    "subclass carries the implementation")
            elif not func.state_changing:
                status = MODELLED
                reason = ("read-only internal helper: it cannot change state and "
                          "is not part of the state search")
            elif func.name in resolved_helpers:
                status = MODELLED
                reason = ("internal helper is modelled and inlined at its call "
                          "point by the synthesizer")
            elif _internal_only_guarded_callers(func, contract, op_models, contexts):
                reachable = False
                status, reason = UNREACHABLE, (
                    "internal helper reachable only through attacker-excluding "
                    "guarded callers; out of reach for an unprivileged actor")
            else:
                status = UNMODELLED
                caller_blocker = _caller_guard_blocker(
                    func, contract, op_models, contexts)
                reason = ("internal function is reachable but is not an operation in "
                          "the model alphabet; its body is not simulated")
                if caller_blocker:
                    reason += (f" (its caller's `msg.sender == {caller_blocker[0]}` "
                               "guard does not exclude an unprivileged actor: "
                               f"{caller_blocker[1]} writes "
                               f"`{caller_blocker[0]}` without one)")
        else:
            status = UNREACHABLE
            reason = ("internal/private function is not called by any externally "
                      "reachable function")

        # A modelled external function that calls a non-operation internal helper
        # is not actually modelled: the runtime would abort at that call. A helper
        # the synthesizer resolved is the exception -- it runs at the call point.
        for callee in sorted(internal_targets.get(func.name, ())):
            callee_func = _helper_named(callee, contract.functions)
            if callee_func is not None and getattr(callee_func, "declaration_only", False):
                # A body-less callee is a virtual override point; the concrete
                # subclass's own coverage checks the override.
                continue
            if callee_func is None or not callee_func.externally_callable:
                if callee in resolved_helpers:
                    continue
                if status == MODELLED and func.state_changing:
                    status = UNMODELLED
                    reason = (f"calls internal function {callee!r}, which is not an "
                              "operation in the model alphabet")

        function_cov.append(FunctionCoverage(
            contract=contract.name,
            name=func.name,
            signature=func.signature,
            path=contract.path,
            line=func.line,
            visibility=func.visibility,
            reachable=reachable,
            status=status,
            reason=reason,
            modelled_statements=modelled_statements,
        ))

        if model is not None and model.unmodelled:
            for statement in model.unmodelled:
                statement_cov.append(StatementCoverage(
                    contract=contract.name,
                    function=func.name,
                    path=contract.path,
                    line=_statement_line(func, statement),
                    statement=statement,
                    # A statement inherits its function's reachability: a guard
                    # that excludes every unprivileged actor excludes the
                    # statement too, so it is not a gap in the search.
                    status=(UNREACHABLE if not reachable
                            else MODELLED if not func.state_changing
                            else UNMODELLED),
                    reason=(f"inside {func.name!r}, which is out of reach for an "
                            "unprivileged actor"
                            if not reachable
                            else "read-only statement: it cannot change state"
                            if not func.state_changing
                            else "statement outside the modelled subset"),
                ))

        # Internal edges are a gap when their target is not an operation.
        for callee in sorted(internal_targets.get(func.name, ())):
            callee_func = _helper_named(callee, contract.functions)
            if callee_func is None:
                continue
            if getattr(callee_func, "declaration_only", False):
                continue
            edge_cov.append(CallEdgeCoverage(
                caller=contract.name,
                caller_op=func.name,
                callee=contract.name,
                callee_op=callee,
                status=(MODELLED if (callee_func.externally_callable
                        and callee in op_models and op_models[callee].modelled)
                        or not callee_func.state_changing
                        or callee in resolved_helpers
                        else UNMODELLED),
                reachable=reachable,
                reason=("internal call target is an operation in the model"
                        if callee_func.externally_callable
                        and callee in op_models and op_models[callee].modelled
                        else "read-only internal call: no state change"
                        if not callee_func.state_changing
                        else "internal helper is inlined at its call point"
                        if callee in resolved_helpers
                        else "internal call target is not an operation in the model"),
                evidence=f"{contract.name}.{func.name} -> {callee}",
                kind="internal",
            ))

        # External calls are not applied by a single-contract model.
        if model is not None:
            for call in model.calls:
                if not getattr(call, "receiver", ""):
                    continue
                edge = CallEdgeCoverage(
                    caller=contract.name,
                    caller_op=func.name,
                    callee=getattr(call, "receiver", ""),
                    callee_op=getattr(call, "op", ""),
                    status=EXTERNAL,
                    reachable=reachable,
                    reason=("external call is applied only by a protocol composition; "
                            "a single-contract model does not move the callee state"),
                    evidence=f"{contract.name}.{func.name} -> {call.receiver}.{call.op}",
                    kind="external",
                )
                delegate_target = ""
                if getattr(call, "op", "") == "delegatecall":
                    delegate_target = (_delegate_target(contract.name, tree)
                                       or _delegate_by_interface(contract.name,
                                                                 tree))
                if delegate_target:
                    edge = replace(
                        edge, status=MODELLED, kind="delegate-proxy",
                        reason=(f"proxy delegatecall to {delegate_target} (in the "
                                "tree): the forward is modelled and the target's "
                                "code is covered by its own contract's ledger"))
                elif (getattr(call, "receiver", "") == "super"
                      and getattr(call, "op", "") in
                      (getattr(target, "_super_helpers", None) or {})):
                    # ``super._pause()`` runs the base's body against *this*
                    # contract's storage, and the synthesiser built exactly that
                    # model (``_super_helpers``). The receiver names no composed
                    # contract, so the ledger used to read the call as an
                    # external gap on every OZ-derived contract.
                    edge = replace(
                        edge, status=MODELLED, kind="super-call",
                        reason=("super call: the base body is modelled and runs "
                                "against this contract's storage"))
                elif _is_native_transfer(call, tree, receivers):
                    # ``payable(x).transfer(v)`` / ``x.send(v)`` to an address that
                    # holds no contract in the tree runs no code the model could
                    # miss: the value leaves the contract and the model moves it.
                    # Reporting it as an unresolved external call made every
                    # contract that pays ether with ``transfer`` look incomplete.
                    edge = replace(
                        edge, status=MODELLED, kind="native-transfer",
                        reason=("native ether transfer to a non-contract address: "
                                "the model debits the contract and credits the "
                                "recipient, and no callee code runs"))
                elif _is_actor_callback(edge, _actor_chosen_slots(op_models.values())):
                    # The actor chooses the code at the other end; the model
                    # explores a bounded re-entry and moves the value, so the
                    # edge is covered even though no contract is named.
                    edge = replace(
                        edge, status=MODELLED, kind="actor-callback",
                        reason=("actor-controlled callback: modelled as a bounded "
                                "re-entry and the value transfer"))
                elif _is_getter_read(edge, contract, tree, receivers):
                    # ``token.totalSupply()`` is a public state variable read.
                    # It cannot change state, so it is outside the state search
                    # exactly as a view function is -- not an unresolved call.
                    edge = replace(
                        edge, status=MODELLED, kind="getter-read",
                        reason=("read-only getter: a public state variable read "
                                "cannot change state"))
                elif (not getattr(call, "require_return", False)
                      and _read_only_external(edge.callee, edge.callee_op,
                                              contract, tree, [func])):
                    # ``CToken(cToken).getAccountSnapshot()`` is a view on a
                    # declared type: it cannot change state, and the model binds
                    # its return as a bounded opaque input. A single-contract
                    # search does not need the composition for a read.
                    edge = replace(
                        edge, status=MODELLED, kind="external-read",
                        reason=("read-only external call: a view/getter cannot "
                                "change state; its return is a bounded opaque "
                                "input, not a state-search gap"))
                elif (edge.callee in receivers or edge.callee in tree
                      or _path_contract(edge.callee, contract, tree)):
                    # The declared type names a contract in this tree: a single
                    # contract cannot move its state, but the composition can, so
                    # the edge is resolvable and says which contract resolves it.
                    # A struct field is walked to its declared type, because
                    # ``proposals[i].splitData[0].newDAO`` is a ``DAO`` even
                    # though the receiver is not a bare state variable.
                    linked_name = (receivers[edge.callee] if edge.callee in receivers
                                   else edge.callee if edge.callee in tree
                                   else _path_contract(edge.callee, contract, tree))
                    callee_op = edge.callee_op
                    if callee_op in ("call", "send", "transfer", "staticcall"):
                        # A low-level call runs the linked contract's
                        # receive/fallback; name that op so the composition's
                        # link (which resolves the same call) shares this key.
                        surface = tree.get(linked_name) if tree else None
                        names = ({f.name for f in surface.functions}
                                 if surface else set())
                        if callee_op not in names:
                            for fb in ("fallback", "receive"):
                                if fb in names:
                                    callee_op = fb
                                    break
                    if (linked_name == contract.name and callee_op in op_models
                            and op_models[callee_op].modelled):
                        # A receiver of the contract's own type runs this
                        # contract's code -- on ``this`` or a child instance of
                        # the same type -- and that operation is modelled, so the
                        # call is covered without a composition.
                        edge = replace(
                            edge, status=MODELLED, kind="self-call", callee=linked_name,
                            callee_op=callee_op,
                            evidence=f"{contract.name}.{func.name} -> {linked_name}.{callee_op}",
                            reason=("a self-typed call runs this contract's own "
                                    "modelled operation (on this or a child instance)"))
                    else:
                        edge = replace(
                            edge, status=LINKED, kind="link", callee=linked_name,
                            callee_op=callee_op,
                            evidence=f"{contract.name}.{func.name} -> {linked_name}.{callee_op}",
                            reason=("the receiver's declared type is this contract; the "
                                    "protocol composition models the call, a single-contract "
                                    "search does not"))
                edge_cov.append(edge)

        branches = len([e for e in (model.effects if model is not None else ())
                        if getattr(e, "condition", None) is not None])
        path_cov.append(PathCoverage(
            contract=contract.name,
            function=func.name,
            path=contract.path,
            line=func.line,
            status=status,
            reason=("function-level path coverage only; branch enumeration is "
                    "bounded by the certifier depth" if status == MODELLED else reason),
            branches=branches,
            guards=len(model.guards) if model is not None else 0,
        ))

    # An inherited operation is an operation of the *deployed* contract. The
    # ledger above walks this file's declarations only, so a subclass that
    # declares two functions and inherits forty reported ``0/1 reachable
    # functions modelled`` for a model of forty operations (measured on Across's
    # Optimism SpokePool, whose ``SpokePool`` base carries every relay operation).
    # The model's own operations are counted here, and the surface that declares
    # each one supplies its ``file:line``.
    counted = {f.name for f in function_cov}
    # The declaring surface is a real one from the tree, an ancestor first: the
    # inheritance closure is a *merged* copy named after the child, so reading it
    # first attributed an inherited operation to the child's own file.
    ancestors = {str(getattr(s, "name", "")) for s in contexts}
    ordered = ([s for s in tree.values() if str(s.name) in ancestors]
               + [s for s in tree.values() if str(s.name) not in ancestors])
    declaring: dict[str, tuple[Any, Any]] = {}
    for surface in ordered:
        for fn in getattr(surface, "functions", ()) or ():
            declaring.setdefault(fn.name, (surface, fn))
    model_names = list(op_models)
    for name in getattr(report, "unmodelled_ops", ()) or ():
        if name not in model_names:
            model_names.append(name)
    for name in model_names:
        if name in counted or name in getters:
            continue
        surface, fn = declaring.get(name, (contract, None))
        model = op_models.get(name)
        modelled = model is not None and getattr(model, "modelled", False)
        inherited = str(getattr(surface, "name", "")) != contract.name
        if fn is not None and not getattr(fn, "state_changing", True):
            status, reason = MODELLED, (
                "read-only function: it cannot change state and is not part of "
                "the state search")
        elif modelled:
            status, reason = MODELLED, (
                f"modelled operation inherited from {surface.name}" if inherited
                else "modelled operation")
        else:
            status = UNMODELLED
            reason = ("the statement parser rejected at least one statement"
                      if model is not None
                      else "no executable operation was synthesized")
            if inherited:
                reason += f" (inherited from {surface.name})"
        function_cov.append(FunctionCoverage(
            contract=contract.name,
            name=name,
            signature=str(getattr(fn, "signature", "") or name),
            path=str(getattr(surface, "path", "") or contract.path),
            line=int(getattr(fn, "line", 0) or 0),
            visibility=str(getattr(fn, "visibility", "") or "external"),
            reachable=True,
            status=status,
            reason=reason,
            modelled_statements=(len(getattr(model, "effects", ()))
                                 + len(getattr(model, "calls", ()))) if modelled else 0,
        ))

    if not contract.functions:
        notes.append("the contract exposes no function surface")
    if any(f.status == UNMODELLED and f.reachable for f in function_cov):
        notes.append("at least one reachable function is outside the model; "
                     "a clean search result is not a clean target result")
    if any(e.kind == "actor-callback" for e in edge_cov):
        notes.append("an actor-controlled callback is modelled as a bounded "
                     "re-entry and a value transfer, not an unresolved external call")
    linked = sorted({(e.caller, e.callee) for e in edge_cov
                     if e.status == LINKED and e.reachable})
    if linked:
        notes.append("call edge(s) resolve to a contract in this tree ("
                     + ", ".join(f"{caller} -> {callee}" for caller, callee in linked)
                     + "); the protocol composition models them, a single-contract "
                       "search does not")
    if any(e.status == EXTERNAL and e.reachable for e in edge_cov):
        notes.append("external calls are unresolved in this single-contract ledger; "
                     "compose the protocol to resolve them")

    # An in-tree ``new T(...)`` whose constructor state the model could not bind
    # leaves the child's slots unknown, not zero. It is a reachable gap with its
    # ``file:line`` so the target is never reported clean on the strength of it.
    creation_cov: list[CreationCoverage] = []
    reachable_names = {f.name for f in contract.functions
                       if f.externally_callable or f.name in reachable_internal
                       or f.is_constructor}
    for binding in getattr(report, "creations", ()) or ():
        effect = binding.effect
        if effect.function not in reachable_names:
            continue
        statement = (f"new {effect.child_type}(" + ", ".join(effect.args) + ")")
        if binding.applied:
            status = MODELLED
            reason = ("the creation's constructor state is bound from its "
                      "arguments and applied to the child instance")
        else:
            status = UNMODELLED
            reason = binding.reason or "the creation's constructor state is unknown"
        creation_cov.append(CreationCoverage(
            contract=contract.name,
            function=effect.function,
            path=effect.file or contract.path,
            line=effect.line,
            child_type=effect.child_type,
            marker=effect.marker,
            statement=statement,
            status=status,
            reason=reason,
        ))
    if any(c.status == UNMODELLED for c in creation_cov):
        notes.append(
            "an in-tree creation's constructor state could not be bound; the "
            "child is not modelled at zero, it is a named gap")

    return ModelCoverage(
        contracts=(contract.name,),
        functions=tuple(function_cov),
        statements=tuple(statement_cov),
        call_edges=tuple(edge_cov),
        paths=tuple(path_cov),
        creations=tuple(creation_cov),
        notes=tuple(notes),
    )



def _direct_owner_guard(guard_text: tuple) -> "str | None":
    """The owner slot of a *direct* ``require(msg.sender == X)`` guard.

    Only the direct form is recognised here; the indirect form is resolved by
    :func:`_guard_slot` and the ``only*`` shortcut is never trusted.
    """
    import re

    for text in guard_text or ():
        if text.startswith("require("):
            m = (re.search(r"msg\.sender\s*==\s*([A-Za-z_]\w*)", text)
                 or re.search(r"\b([A-Za-z_]\w*)\s*==\s*msg\.sender", text))
            if m:
                return m.group(1)
        elif text.startswith("if ("):
            m = (re.search(r"msg\.sender\s*!=\s*([A-Za-z_]\w*)", text)
                 or re.search(r"\b([A-Za-z_]\w*)\s*!=\s*msg\.sender", text))
            if m:
                return m.group(1)
    return None


def _resolve_expr(expr: str, contract: Any, depth: int) -> "str | None":
    """Resolve a guard operand to a state slot, following a view helper's return.

    ``owner()`` whose body is ``return _owner;`` resolves to ``_owner`` when it is
    a declared state variable. A namespaced-storage read (``OwnableStorage.layout()
    ._owner``) or a mapping read does not resolve and stays a gap.
    """
    import re

    expr = (expr or "").strip()
    m = re.fullmatch(r"([A-Za-z_]\w*)\s*\(\s*\)", expr)
    if m:
        if depth <= 0:
            return None
        f = next((f for f in contract.functions if f.name == m.group(1)), None)
        if f is None:
            return None
        body = f.body or ""
        # A namespaced (ERC-7201) field: ``return Lib.layout()._owner;``.
        r = re.search(r"\breturn\s+[A-Za-z_]\w*\s*\.\s*layout\s*\(\s*\)\s*\.\s*([A-Za-z_]\w*)\s*;", body)
        if r:
            return r.group(1)
        r = re.search(r"\breturn\s+([A-Za-z_]\w*)\s*(\(\s*\))?\s*;", body)
        if not r:
            return None
        return _resolve_expr(r.group(1) + ("()" if r.group(2) else ""), contract, depth - 1)
    if expr in set(getattr(contract, "state_vars", ())):
        return expr
    return None


def _slot_from_body(body: str, contract: Any, depth: int) -> "str | None":
    """The state slot a ``msg.sender == ...`` guard in ``body`` checks, if any."""
    import re

    if depth <= 0 or not body:
        return None
    ident = r"([A-Za-z_]\w*(?:\s*\(\s*\))?)"
    # ``msg.sender`` and OpenZeppelin v5's ``_msgSender()`` are the same actor;
    # ``require(x == s)`` and ``if (x != s) revert`` are the same check.
    sender = r"(?:msg\.sender|_msgSender\s*\(\s*\))"
    for pattern in (
        rf"require\s*\(\s*{sender}\s*==\s*{ident}",
        rf"require\s*\(\s*{ident}\s*==\s*{sender}",
        rf"if\s*\(\s*{sender}\s*!=\s*{ident}\s*\)",
        rf"if\s*\(\s*{ident}\s*!=\s*{sender}\s*\)",
    ):
        for m in re.finditer(pattern, body):
            slot = _resolve_expr(m.group(1), contract, depth)
            if slot:
                return slot
    # A call to an internal function that is itself guarded
    # (``_authorizeUpgrade(impl);`` with ``onlyOwner``) makes the caller guarded:
    # the callee reverts for a non-owner, so the caller reverts before any effect.
    # Only the *first* statement counts, because the guard must dominate the
    # body: a state write before it is attacker-reachable, and crediting the
    # call there would call an open function unreachable. Arguments must be
    # simple (no nested call, which could revert for an unrelated reason), and a
    # body with ``try``/``catch`` is skipped because a caught revert is not a guard.
    if "try" not in body and "catch" not in body:
        first = re.match(r"\s*([A-Za-z_]\w*)\s*\((?:[^()]|\([^()]*\))*\)\s*;",
                         body)
        if first is not None:
            f = next((f for f in contract.functions if f.name == first.group(1)),
                     None)
            if f is not None:
                slot = _func_guard_slot(f, contract, depth - 1)
                if slot:
                    return slot
    return None


def _func_guard_slot(func: Any, contract: Any, depth: int = 4) -> "str | None":
    """The slot a function's own modifiers/body guard on ``msg.sender``."""
    mods = {name: body for name, body in getattr(contract, "modifier_bodies", ())}
    for mod in getattr(func, "modifiers", ()):
        slot = _slot_from_body(mods.get(mod, ""), contract, depth)
        if slot:
            return slot
    return _slot_from_body(func.body or "", contract, depth)


def _guard_slot(model: Any, contract: Any, func: Any, depth: int = 4) -> "str | None":
    """The slot a direct-or-indirect ``msg.sender == <slot>`` guard checks.

    Follows a direct ``require`` in the model, an inlined modifier body, and one
    or more view helpers (``onlyOwner`` -> ``_checkOwner()`` -> ``owner()`` ->
    ``_owner``). The ``only*`` shortcut is never used: it is a heuristic the
    synthesiser itself flags as unsafe for a guard like ``onlyTokenholders``.
    """
    slot = _direct_owner_guard(getattr(model, "guard_text", ()))
    if slot:
        return slot
    slot = _func_guard_slot(func, contract, depth)
    if slot:
        return slot
    for call in getattr(model, "calls", ()):
        f = next((f for f in contract.functions if f.name == getattr(call, "op", "")), None)
        if f is not None:
            slot = _slot_from_body(f.body or "", contract, depth)
            if slot:
                return slot
    return _body_guard_slot(func, contract, depth)


#: A call in an *unmodelled* body: the model has no calls to follow, so the
#: guard is looked for in the body text instead (``_authorizeUpgrade(x);``).
_BODY_CALL = re.compile(r"\b([A-Za-z_]\w*)\s*\(")

#: A state write, used to prove the guarded call dominates the body: a write
#: before the guard would be attacker-reachable and defeats the exclusion.
_BODY_WRITE = re.compile(
    r"\b[A-Za-z_]\w*(?:\s*\[[^\]]*\])?(?:\s*\.\s*[A-Za-z_]\w*)?\s*"
    r"(?:\+|-|\*|/|%|\||&|\^)?=(?!=)")

_KEYWORDS = frozenset({
    "if", "for", "while", "return", "require", "assert", "revert", "emit",
    "new", "delete", "assembly", "unchecked", "function", "else", "try",
    "catch", "abi", "type", "this", "super", "msg", "block", "tx", "payable",
})


def _body_guard_slot(func: Any, contract: Any, depth: int = 4) -> "str | None":
    """The slot an *unmodelled* body's own internal call guards on.

    ``UUPSUpgradeable.upgradeToAndCall`` is guarded by ``onlyProxy`` and its
    authority lives in ``_authorizeUpgrade`` -- an internal function the
    subclass overrides with ``onlyOwner``. The body cannot be modelled (it ends
    in a delegatecall to code that does not exist yet), so the model has no
    calls to follow and the function was reported as an attacker-reachable gap
    even though every path runs the owner check first.

    Sound because the guarded call must *dominate* the body: a state write
    before it would be attacker-reachable, and such a body is left a gap.
    """
    if depth <= 0:
        return None
    body = func.body or ""
    if "try" in body or "catch" in body:
        # A caught revert is not a guard: the call must propagate.
        return None
    for match in _BODY_CALL.finditer(body):
        name = match.group(1)
        if name in _KEYWORDS:
            continue
        callee = next((f for f in contract.functions
                       if f.name == name and f is not func), None)
        if callee is None:
            continue
        slot = _func_guard_slot(callee, contract, depth - 1)
        if not slot:
            continue
        prefix = body[:match.start()]
        # The guard must *dominate*: nothing but the opening brace may precede
        # it, and no state write may. A conditional or late call guards only
        # some paths, so the body stays a reachable gap.
        if prefix.strip(" \t\r\n{"):
            return None
        if _BODY_WRITE.search(prefix):
            return None
        return slot
    return None


def _function_guard_slot(func: Any, contract: Any) -> "str | None":
    """The slot a function is guarded on, by modifier, body, or body call."""
    return (_func_guard_slot(func, contract)
            or _body_guard_slot(func, contract))


def _only_guarded_callers(func: Any, contract: Any, slot: str) -> bool:
    """True if every caller of an internal writer is guarded on the same slot.

    An internal helper that writes the slot is not attacker-reachable when the
    only functions that call it are themselves guarded on that slot (OZ routes
    ``transferOwnership``/``renounceOwnership`` through ``_transferOwnership``).
    Conservative: a writer with no discoverable caller, or with any unguarded
    caller, is treated as reachable.
    """
    callers = [f for f in contract.functions
               if f is not func and not f.is_constructor and func.name in (f.body or "")]
    if not callers:
        return False
    return all(_function_guard_slot(c, contract) == slot for c in callers)


def _internal_only_guarded_callers(func: Any, contract: Any, op_models: Any,
                                   contexts: "tuple[Any, ...] | list[Any]" = ()) -> bool:
    """True if every caller of an internal function is an attacker-excluding
    guarded *external* (so an unprivileged actor cannot reach it).

    Bounded and conservative: an internal caller, an unguarded external caller,
    or no discoverable caller keeps the function a real (UNMODELLED) gap.
    """
    callers = [f for f in contract.functions
               if f is not func and not f.is_constructor and func.name in (f.body or "")]
    if not callers:
        return False
    for c in callers:
        if not c.externally_callable:
            return False
        guard = _guarded_unreachable(op_models.get(c.name), contract, c, contexts)
        if guard is None or guard[2]:
            return False  # unguarded, or the guard is defeated by another writer
    return True


def _inheritance_closure(contract: Any, tree: Mapping[str, Any]) -> Any:
    """``contract`` with every base's functions, state and modifiers merged.

    The derived declaration wins: its override of ``_authorizeUpgrade`` is the
    one the runtime runs, and the base's copy is the same code read in a context
    that cannot resolve a modifier declared in a *sibling* base.
    """
    functions: dict[str, Any] = {}
    state: list[str] = []
    modifiers: dict[str, str] = {}
    pending, seen = [contract], set()
    while pending:
        surface = pending.pop(0)
        if surface is None or surface.name in seen:
            continue
        seen.add(surface.name)
        for func in surface.functions:
            functions.setdefault(func.name, func)
        for name in surface.state_vars:
            if name not in state:
                state.append(name)
        for name, body in surface.modifier_bodies:
            modifiers.setdefault(name, body)
        pending.extend(tree.get(base) for base in (surface.bases or ()))
    return replace(contract, functions=tuple(functions.values()),
                   state_vars=tuple(state),
                   modifier_bodies=tuple(modifiers.items()))


def _derived_contexts(contract: Any, tree: Mapping[str, Any]) -> list[Any]:
    """Concrete contracts that inherit ``contract``, with their closure merged.

    A base is composed because a derived contract inherits it, and the guard a
    base cannot resolve may be declared one sibling away in the derived
    contract's closure. Measuring the base alone reported ``upgradeToAndCall``
    as an attacker-reachable gap on every UUPS contract.
    """
    contexts = []
    for surface in tree.values():
        if surface.name == contract.name or contract.name not in (surface.bases or ()):
            continue
        if getattr(surface, "kind", "") not in ("", "contract"):
            continue
        merged = _inheritance_closure(surface, tree)
        if contract.name in {base for base in (surface.bases or ())}:
            contexts.append(merged)
    return contexts


def _may_write_slot(body: str, slot: str) -> bool:
    """True when an unparsed region could write ``slot``.

    A ``delegatecall`` runs arbitrary code at the caller's storage, so it can
    write any slot. Inline ``assembly`` is only credited with a write to the
    slot it *names*: ``Initializable.isConstructor`` reads
    ``extcodesize(address())`` inside an assembly block, and treating that as a
    write to every slot defeated every guard in the tree.
    """
    if "delegatecall" in body:
        return True
    return bool(re.search(r"\bassembly\b", body)
                and re.search(rf"\b{re.escape(slot)}\b", body))


def _slot_blocker(slot: str, contract: Any, func: Any) -> "str | None":
    """The first function that can write ``slot`` without a sender guard.

    Named rather than merely reported: the usual blocker is the one-shot
    initializer (``__Ownable_init`` writes the owner from ``initialize``, which
    is guarded by ``initializer``, not by an address), and an operator needs to
    see that the exclusion rests on the deployment having initialized the
    proxy.
    """
    import re

    write_re = re.compile(rf"\b{re.escape(slot)}\s*(?:=|\+=|-=|\*=|/=|%=|\+\+|--)")
    for other in contract.functions:
        if other.is_constructor or other is func:
            continue
        body = other.body or ""
        if not (write_re.search(body) or _may_write_slot(body, slot)):
            continue
        if _func_guard_slot(other, contract) == slot:
            continue  # a writer guarded on the same slot is not attacker-callable
        if not other.externally_callable and _only_guarded_callers(other, contract, slot):
            continue  # an internal writer reached only through guarded callers
        return _entry_point_for(other, contract)
    return None


def _entry_point_for(func: Any, contract: Any, depth: int = 2) -> str:
    """The externally callable function that reaches ``func``, else its name.

    The blocker is usually an internal writer (``_transferOwnership``) reached
    from an entry point whose only guard is one-shot (``initialize``). Naming
    the entry point is what the operator can act on.
    """
    if func.externally_callable or depth <= 0:
        return func.name
    for caller in contract.functions:
        if caller is func or caller.is_constructor:
            continue
        if func.name in (caller.body or ""):
            return _entry_point_for(caller, contract, depth - 1)
    return func.name


def _caller_guard_blocker(func: Any, contract: Any, op_models: Any,
                          contexts: "tuple[Any, ...] | list[Any]" = ()
                          ) -> "tuple[str, str] | None":
    """The (slot, writer) that defeats the guard of a helper's callers.

    A helper is unreachable only when every caller's guard excludes an
    unprivileged actor. When one caller's guard is defeated, naming the writer
    says what the exclusion would have rested on.
    """
    for caller in contract.functions:
        if caller is func or caller.is_constructor or not caller.externally_callable:
            continue
        if func.name not in (caller.body or ""):
            continue
        guard = _guarded_unreachable(op_models.get(caller.name), contract, caller, contexts)
        if guard is not None and guard[2]:
            return guard[0], guard[2]
    return None


def _guarded_unreachable(model: Any, contract: Any, func: Any,
                         contexts: "tuple[Any, ...] | list[Any]" = (),
                         ) -> "tuple[str, str, str] | None":
    """The guard slot if a direct/indirect owner guard excludes every actor.

    Sound because the condition is *no attacker-reachable function can change the
    slot*: every other non-constructor function that writes it (directly, or via
    ``delegatecall``/``assembly``) must itself be guarded on the same slot, which
    an unprivileged caller cannot satisfy. Otherwise the guard could be satisfied
    and the function stays a real (UNMODELLED) gap.

    ``contexts`` are concrete derived contracts' merged closures: a guard the
    declaring base cannot resolve (a sibling base's ``onlyOwner``, an override
    declared in the derived contract) is resolved there, which is where the code
    actually runs.
    """
    slot = _guard_slot(model, contract, func)
    if slot is not None:
        return slot, "", _slot_blocker(slot, contract, func) or ""
    for merged in contexts:
        slot = _guard_slot(model, merged, func)
        if slot is not None:
            return slot, merged.name, _slot_blocker(slot, merged, func) or ""
    return None


def coverage_for_contract(contract: ContractSurface, report: Any,
                          target: Optional[Any] = None,
                          *, tree: Mapping[str, ContractSurface] = {}) -> ModelCoverage:
    """Build the ledger for one contract's synthesized model.

    ``tree`` maps the source tree's contract names to their surfaces, so a call
    through a state variable of contract type is reported as resolvable by the
    protocol composition instead of as an unknown external call.
    """
    return _coverage_for_contract(contract, report, target, tree)


def render_gap(gap: Mapping[str, Any]) -> str:
    """One line naming a gap and where it is, whatever its shape.

    A function gap names the function, a statement gap quotes the statement, and
    a call-edge gap names the edge: printing ``path:line`` alone rendered every
    unresolved call as an anonymous ``- gap: :``.
    """
    where = ""
    if gap.get("path"):
        where = f"{gap['path']}:{gap.get('line', '')} ".strip() + " "
    kind = str(gap.get("kind") or "")
    if kind == "statement":
        subject = f"{gap.get('function', '')}: {gap.get('statement') or ''}"
    elif kind == "creation":
        subject = (f"{gap.get('function', '')}: {gap.get('statement') or ''} "
                   f"({gap.get('child_type', '')})")
    elif gap.get("caller_op") or gap.get("callee_op"):
        subject = (f"{gap.get('caller', '')}.{gap.get('caller_op', '')} -> "
                   f"{gap.get('callee', '')}.{gap.get('callee_op', '')}")
    else:
        subject = str(gap.get("function") or gap.get("name") or gap.get("contract") or "")
    detail = str(gap.get("statement") if kind != "statement" and gap.get("statement")
                 else gap.get("reason") or "")
    line = f"{where}{subject}".strip()
    return f"{line} - {detail}" if detail else line


def coverage_for_target(target: Any) -> ModelCoverage:
    """The ledger for any target, including hand-written registry targets.

    A hand-written target declares its operations directly; every declared
    operation is modelled by construction. A synthesized target carries its own
    ledger, which is returned unchanged. A target that declares the field but
    carries no ledger was supposed to be measured, so an absent measurement is
    never silently upgraded to "complete".
    """
    payload = getattr(target, "model_coverage", None)
    if isinstance(payload, ModelCoverage):
        return payload
    if isinstance(payload, dict) and payload:
        return ModelCoverage.from_dict(payload)
    if hasattr(target, "model_coverage"):
        return ModelCoverage(
            available=False,
            notes=("the target declares a model-coverage field but carries no "
                   "ledger; an absent measurement is not a complete model",),
        )
    ops = target.ops() if hasattr(target, "ops") else []
    functions = tuple(FunctionCoverage(
        contract=getattr(target, "name", "target"),
        name=op.name,
        signature=op.name,
        path="",
        line=0,
        visibility="external",
        reachable=True,
        status=MODELLED,
        reason="declared operation of a hand-written target",
    ) for op in ops)
    return ModelCoverage(
        contracts=(getattr(target, "name", "target"),),
        functions=functions,
        notes=("hand-written target: every declared operation is modelled by "
               "construction; no source-level statement ledger exists",),
    )


#: A receiver whose code the actor chooses at call time.
_ACTOR_RECEIVERS = frozenset({"msg.sender", "tx.origin", "__sender__", "sender"})
#: Low-level sends whose target the actor picks; a ``delegatecall`` is not one
#: of them, because it runs the callee's code in this contract's storage.
_ACTOR_CALL_OPS = frozenset({"call", "transfer", "send"})


def _is_native_transfer(call: Any, tree: Mapping[str, Any],
                        receivers: Mapping[str, Any]) -> bool:
    """A native ``transfer``/``send`` whose receiver holds no contract in the tree.

    ``token.transfer(to, amount)`` takes two arguments and stays an unresolved
    external call; ``payable(x).transfer(amount)`` takes one and is fully modelled
    as a payment. A receiver that *is* a contract in the tree keeps its edge,
    because its ``receive``/``fallback`` is real code the single-contract model
    does not run.
    """
    receiver = str(getattr(call, "receiver", ""))
    if is_native_transfer(call):
        return receiver not in tree and receiver not in receivers
    if not is_value_only_call(call):
        return False
    # A value-only low-level call runs only the callee's ether intake. A
    # contract that declares no ``receive``/``fallback`` has none, so the call
    # is a pure payment; a contract that declares one keeps the edge, because
    # that body is real code the single-contract model does not run.
    surface = tree.get(receiver) or tree.get(receivers.get(receiver, ""))
    if surface is None:
        return True
    return not any(f.name in ("receive", "fallback") for f in surface.functions)


def _is_getter_read(edge: Any, contract: ContractSurface,
                    tree: Mapping[str, ContractSurface],
                    receivers: Mapping[str, Any]) -> bool:
    """Whether the edge calls a public state variable's getter on a known type."""
    op = str(getattr(edge, "callee_op", ""))
    if not op:
        return False
    receiver = str(getattr(edge, "callee", ""))
    name = receivers.get(receiver) or _path_contract(receiver, contract, tree)
    surface = tree.get(name) if name else None
    return bool(surface) and op in (getattr(surface, "state_vars", ()) or ())


def _is_actor_callback(edge: Any, slots: frozenset[str] = frozenset()) -> bool:
    callee = str(getattr(edge, "callee", ""))
    op = str(getattr(edge, "callee_op", ""))
    if callee in _ACTOR_RECEIVERS and op in _ACTOR_CALL_OPS:
        return True
    # Only a low-level ``call`` re-enters; ``transfer``/``send`` forward 2300 gas
    # and are already covered as a native transfer.
    return op == "call" and _stored_actor_receiver(callee, slots)


def _self_dispatch(caller: str, receiver: str, op: str, target: Any) -> bool:
    """Whether a cast receiver names the caller and its own operation is modelled."""
    if (receiver or "").strip() in ("address(this)", "this"):
        # The composition runs the caller's own code for this receiver (a cast
        # of ``address(this)`` does not move the code), so the edge is covered.
        model = target.op_model(op)
        return bool(model is not None and model.modelled)
    match = re.match(r"^([A-Za-z_]\w*)\s*\((.*)\)$", receiver or "")
    if not match or match.group(2).strip() not in ("address(this)", "this"):
        return False
    typ = match.group(1)
    contract = getattr(target, "contract", None)
    if contract is None:
        return False
    bases = tuple(getattr(contract, "bases", ()) or ())
    if caller != typ and typ not in bases:
        return False
    model = target.op_model(op)
    return bool(model is not None and model.modelled)


def _read_only_members(surface: Optional[ContractSurface],
                       surfaces: Mapping[str, ContractSurface],
                       seen: Optional[set[str]] = None) -> set[str]:
    """Read-only member names: ``view``/``pure`` functions and public getters.

    A read-only member cannot change state, so a call to it is a bounded input,
    never a state-search gap. The set is gathered across the base chain so a
    getter or view function a type inherits still counts.
    """
    seen = set() if seen is None else seen
    if surface is None or surface.name in seen:
        return set()
    seen.add(surface.name)
    out = {f.name for f in surface.functions
           if getattr(f, "mutability", "") in ("view", "pure", "constant")}
    out |= set(getattr(surface, "state_vars", ()) or ())
    for base in getattr(surface, "bases", ()) or ():
        out |= _read_only_members(surfaces.get(_bare_type(base)), surfaces, seen)
    return out


@lru_cache(maxsize=4096)
def _declared_types_in_body(name: str, body: str) -> tuple[str, str]:
    """``(cast-declared, declared)`` type names for a local, from one body.

    The two patterns embed the variable's own name, so they were rebuilt for
    every call -- and ``protocol_coverage`` asks once per edge per name, which
    made this the largest single cost of a model build. The answer is a pure
    function of the body text and the name, so it is memoised.
    """
    # ``CToken cToken = CToken(cTokenAddress)``: the model normalises the call
    # ``cToken.getAccountSnapshot()`` to the cast's argument, so the receiver
    # names an ``address`` parameter. The cast initialiser still declares the
    # type the call runs.
    alias = re.search(
        rf"\b([A-Za-z_]\w*)\s+[A-Za-z_]\w*\s*=\s*\1\s*\(\s*{re.escape(name)}\s*\)",
        body)
    match = re.search(rf"\b([A-Za-z_]\w*)\s+{re.escape(name)}\b\s*(?:=|;)", body)
    return (alias.group(1) if alias else "",
            match.group(1) if match else "")


def _local_declared_type(name: str, fn: Any,
                         surfaces: Mapping[str, ContractSurface]) -> str:
    """The declared type of a function-local variable named ``name``.

    ``Comp comp = Comp(getCompAddress());`` and ``CToken cToken = CToken(...)``
    declare locals whose type names a contract in the tree; a call through one is
    a call on that type. Only a type the tree knows is returned, so a ``uint``
    local is never mistaken for a contract.
    """
    body = getattr(fn, "body", "") or ""
    if not isinstance(body, str):
        body = "\n".join(str(part) for part in body)
    alias, declared = _declared_types_in_body(name, body)
    if alias and _bare_type(alias) in surfaces:
        return alias
    return declared if declared and _bare_type(declared) in surfaces else ""


def _trailing_identifier(text: str) -> str:
    """The last name of an lvalue path: ``p[id].recipient`` -> ``recipient``."""
    for part in reversed(re.split(r"[.\[\]()]", str(text))):
        part = part.strip()
        if part.isidentifier():
            return part
    return ""


def _stored_actor_receiver(receiver: str, slots: frozenset[str]) -> bool:
    """Whether ``receiver`` names a slot the actor stores an address into.

    ``p.recipient = _recipient`` makes ``p.recipient.call(...)`` a call the actor
    is on the other end of -- the callback ``msg.sender.call`` already models,
    one hop removed. The executor decides at run time whether the stored address
    is the actor; a stranger's address is a path outcome, not a coverage gap.
    """
    if not slots:
        return False
    name = _trailing_identifier(receiver)
    return bool(name) and name in slots


def _caller_chosen_receiver(fns: list, receiver: str) -> bool:
    """Whether ``receiver`` is one of the calling function's own parameters.

    A parameter is supplied by the caller, so the caller decides what code runs
    at that call. A cast around it (``IFlasher(receiver)``) is identity and
    changes nothing. A value-typed parameter can never be a call receiver, so
    the name match is enough: the parser only produces a receiver for an
    address-like expression.
    """
    name = (receiver or "").strip()
    cast = re.match(r"^[A-Za-z_$][\w$]*\s*\(\s*([A-Za-z_$][\w$]*)\s*\)$", name)
    if cast:
        name = cast.group(1)
    if not name or not name.isidentifier():
        return False
    return any(name in _param_names(fn) for fn in fns)


def _caller_functions(target: Any, op: str) -> list:
    """The surface functions a call edge's ``caller_op`` names."""
    surface = getattr(target, "contract", None)
    if surface is None:
        return []
    return [fn for fn in getattr(surface, "functions", ()) if fn.name == op]


def _param_names(fn: Any) -> set[str]:
    """The parameter names of a surface function, from ``"address receiver"``."""
    return {part.split()[-1] for part in (fn.params or ()) if part.split()}


def _read_only_external(receiver: str, op: str,
                        caller_surface: Optional[ContractSurface],
                        surfaces: Mapping[str, ContractSurface],
                        fns: Iterable[Any] = ()) -> bool:
    """Whether an unresolved external call is a read of a known type.

    ``CToken(cToken).totalBorrows()`` and ``comp.balanceOf()`` are reads: the
    callee's declared type names a contract in the tree and ``op`` is a view
    function or a public getter on it. The model already binds such a value as a
    bounded opaque input, so the edge is covered -- not a state-search gap. A
    write (``comp.transfer``) or an unresolved receiver stays a gap.

    A caller may be overloaded, and a receiver may be a parameter in one overload
    and a function-local in another, so every overload is tried: the call lives in
    exactly one of them and that overload's declaration is the true one.
    """
    cast_type, cast_arg = _split_cast(receiver or "")
    if cast_arg:
        declared_types = [cast_type]
    else:
        declared_types = []
        for fn in (tuple(fns) or (None,)):
            params = _param_types(fn) if fn is not None else {}
            declared = (declared_receiver_type(receiver or "", caller_surface, surfaces, params)
                        if caller_surface is not None else "")
            if fn is not None and (not declared
                                   or _bare_type(declared) not in surfaces):
                # The receiver may be an ``address`` parameter the model
                # normalised from ``CToken cToken = CToken(address)``; the
                # cast initialiser names the type the call runs.
                local = _local_declared_type(receiver or "", fn, surfaces)
                if local:
                    declared = local
            if declared:
                declared_types.append(declared)
        if not declared_types and caller_surface is not None:
            # A call inside an inlined internal helper is attributed to the
            # externally reachable caller, but the local is declared in the
            # helper. Search the whole surface for the local's type.
            for fn in caller_surface.functions:
                declared = _local_declared_type(receiver or "", fn, surfaces)
                if declared:
                    declared_types.append(declared)
        if not declared_types and (receiver or "") in surfaces:
            declared_types = [receiver]
    for declared in declared_types:
        surface = surfaces.get(_bare_type(declared))
        if surface is not None and op and op in _read_only_members(surface, surfaces):
            return True
    return False


def _dedupe_creations(creations: list[CreationCoverage]
                      ) -> list[CreationCoverage]:
    """One entry per creation site.

    A child instance (``T#2``) carries a copy of ``T``'s ledger, so the same
    creation would otherwise be counted twice in the composition. The site
    (contract, function, path, line, child type, status) identifies it uniquely.
    """
    seen: set[tuple] = set()
    out: list[CreationCoverage] = []
    for c in creations:
        key = (c.contract, c.function, c.path, c.line, c.child_type, c.status)
        if key in seen:
            continue
        seen.add(key)
        out.append(c)
    return out


_CANONICAL_MATH_OPS = frozenset({
    "mulDiv", "mulDivRoundingUp", "min", "max", "sqrt", "sqrtRoundingUp",
    "average", "abs", "add", "sub", "mul", "div",
})
_CANONICAL_MERKLE_OPS = frozenset({
    "verify", "verifyCalldata", "processProof", "processProofCalldata",
    "multiProofVerify", "multiProofVerifyCalldata",
})


def _canonical_pure_library(receiver: str, op: str) -> bool:
    """A call to a canonical, pure library function the model already covers.

    ``Math.mulDiv``/``min``/``max`` are computed exactly by ``synthesize`` and
    ``MerkleProof.verify`` returns a boolean the model binds as a bounded input.
    Counting either as an unresolved call edge under-reports coverage -- the
    ledger said "gap" for a call the model handles. ``deployer.deploy`` names a
    real external contract and is deliberately not matched, so it stays a gap.
    """
    base = receiver[7:] if receiver.startswith("return.") else receiver
    if base == "Math":
        return op in _CANONICAL_MATH_OPS
    if base == "MerkleProof":
        return op in _CANONICAL_MERKLE_OPS
    if base == "SafeCast":
        # A checked narrowing cast the model spells `uintN(x)` -- a canonical,
        # pure, well-defined helper, so a call into it is modelled, not a gap.
        return (op.startswith("toUint") or op.startswith("toInt")
                or op in ("toAddress", "toBytes32"))
    return False


def _composed_implementation(targets: Mapping[str, Any], declared: str,
                             op: str) -> Optional[str]:
    """The one composed contract a declared-type receiver runs, or ``None``.

    A ``LINKED`` edge names the receiver's *declared type* (``IOracle``,
    ``ERC20BurnableUpgradeable``), while the composition runs the concrete
    implementation. Exactly one composed contract that is (or inherits) the type
    and models ``op`` is the executor's own resolution; two is ambiguity, and an
    unmodelled body is a gap -- neither may be read as covered.
    """
    matches: list[str] = []
    for name, target in targets.items():
        surface = getattr(target, "contract", None)
        if surface is None:
            continue
        bases = tuple(getattr(surface, "bases", ()) or ())
        if name != declared and declared not in bases:
            continue
        if not any(not f.declaration_only for f in surface.functions):
            continue
        model = target.op_model(op) if hasattr(target, "op_model") else None
        if model is not None and getattr(model, "modelled", False):
            matches.append(name)
    return matches[0] if len(matches) == 1 else None


def _link_names_a_struct(link: Any, tree: Optional[Mapping[str, ContractSurface]]) -> bool:
    """Whether a call link's ``callee_op`` is a struct type (a struct literal).

    ``ForgeVaultV2.Config({...})`` / ``TrancheState(...)`` parses as a call to a
    link named ``Config``/``TrancheState``, but those are struct type names, not
    functions of the callee -- a false link the ledger must not count as a gap.
    """
    surface = (tree or {}).get(getattr(link, "callee", ""))
    if surface is None:
        return False
    names = {s[0] for s in (getattr(surface, "structs", ()) or ())}
    names |= {s[0] for s in (getattr(surface, "file_structs", ()) or ())}
    return getattr(link, "callee_op", None) in names


def protocol_coverage(targets: dict[str, Any],
                      links: Iterable[Any] = (),
                      graph: Optional[Any] = None,
                      *, tree: Optional[Mapping[str, ContractSurface]] = None,
                      ) -> ModelCoverage:
    """Aggregate per-contract ledgers and resolve declared links.

    A link turns a matching ``EXTERNAL`` edge into ``MODELLED`` only when the
    callee operation is itself modelled. An unresolved edge stays a named gap --
    except a read-only external call (a view function or public getter on a
    declared type), which cannot change state and whose return the model already
    binds as a bounded opaque input.
    """
    surfaces: dict[str, ContractSurface] = dict(tree or {})
    for name, tgt in targets.items():
        contract = getattr(tgt, "contract", None)
        if contract is not None:
            surfaces.setdefault(contract.name, contract)
    functions: list[FunctionCoverage] = []
    statements: list[StatementCoverage] = []
    edges: list[CallEdgeCoverage] = []
    paths: list[PathCoverage] = []
    creations: list[CreationCoverage] = []
    contracts: list[str] = []
    notes: list[str] = []
    for name, target in targets.items():
        part = coverage_for_target(target)
        contracts.extend(part.contracts)
        functions.extend(part.functions)
        statements.extend(part.statements)
        edges.extend(part.call_edges)
        paths.extend(part.paths)
        creations.extend(part.creations)
        notes.extend(part.notes)

    # A declaration-only interface is not an executable entry point when a
    # concrete contract in the composition implements it. Leaving it as a
    # reachable gap made every interface-based protocol permanently INCOMPLETE
    # even though the implementation was modelled. The ancestor set is walked
    # transitively: USDT's ``BasicToken`` inherits ``totalSupply`` from
    # ``ERC20Basic`` two hops from ``TetherToken``, which is where the body is.
    def _ancestors(surface: Any, seen: Optional[set] = None) -> set:
        seen = set() if seen is None else seen
        for base_name in getattr(surface, "bases", ()):
            if base_name in seen:
                continue
            seen.add(base_name)
            base = surfaces.get(base_name)
            if base is not None:
                _ancestors(base, seen)
        return seen

    implemented: set[tuple[str, str]] = set()
    for target in targets.values():
        surface = target.contract
        concrete = {f.name for f in surface.functions if not f.declaration_only}
        for name in (surface.name, *_ancestors(surface)):
            for op in concrete:
                implemented.add((name, op))

    def implemented_elsewhere(item: FunctionCoverage) -> bool:
        return (item.contract, item.name) in implemented

    functions = [
        replace(item, reachable=False, status=UNREACHABLE,
                reason=("interface declaration has no body; a concrete "
                        "implementation is modelled in the composed protocol"))
        if (item.status == UNMODELLED
            and item.reason == "interface declaration has no body"
            and implemented_elsewhere(item))
        else item
        for item in functions
    ]
    paths = [
        replace(item, status=UNREACHABLE,
                reason=("interface declaration has no body; a concrete "
                        "implementation is modelled in the composed protocol"))
        if (item.status == UNMODELLED
            and item.reason == "interface declaration has no body"
            and (item.contract, item.function) in implemented)
        else item
        for item in paths
    ]

    def link_for(edge: CallEdgeCoverage) -> Any:
        link = link_by_key.get((edge.caller, edge.caller_op, edge.callee_op))
        if link is not None:
            return link
        # ``DAO`` inherits ``refund`` from ``TokenCreation``: the callgraph
        # infers the link on the contract that *declares* the operation, while
        # the target's model exposes it on the inheriting contract too. The
        # same operation is the same link.
        contract = getattr(targets.get(edge.caller), "contract", None)
        for base in tuple(getattr(contract, "bases", ()) or ()):
            link = link_by_key.get((base, edge.caller_op, edge.callee_op))
            if link is not None:
                return link
        return None

    # A base contract is composed because a derived contract inherits it, and
    # the derived surface carries the same function with every modifier
    # resolvable. Measuring the base's copy in isolation reports a gap for a
    # guard whose modifier lives in a *sibling* base: ``UUPSUpgradeable
    # .upgradeTo`` is ``onlyOwner``, and ``onlyOwner`` is defined in
    # ``OwnableUpgradeable``, which the derived ``DepositPool`` also inherits.
    # When the derived copy is modelled, the base's copy is the same code read
    # in a context that cannot resolve it.
    modelled_ops = {(item.contract, item.name) for item in functions
                    if item.status == MODELLED}
    derived_of: dict[str, set[str]] = {}
    for name, target in targets.items():
        for base in getattr(target.contract, "bases", ()) or ():
            derived_of.setdefault(base, set()).add(name)

    def measured_in_derived(item: FunctionCoverage) -> Optional[str]:
        for derived in sorted(derived_of.get(item.contract, ())):
            if (derived, item.name) in modelled_ops:
                return derived
        return None

    functions = [
        replace(item, reachable=False, status=UNREACHABLE,
                reason=(f"inherited by {derived}, where its modifiers resolve; "
                        "measured there"))
        if item.status == UNMODELLED and (derived := measured_in_derived(item))
        else item
        for item in functions
    ]

    # A statement of a function measured in its derived contract is not a
    # reachable gap either: the function itself is not reachable here.
    inherited_away = {(item.contract, item.name) for item in functions
                      if item.status == UNREACHABLE
                      and item.reason.startswith("inherited by ")}
    statements = [
        replace(item, status=UNREACHABLE,
                reason="the function is inherited by a derived contract, where "
                       "its modifiers resolve; measured there")
        if item.status == UNMODELLED
        and (item.contract, item.function) in inherited_away
        else item
        for item in statements
    ]
    paths = [
        replace(item, status=UNREACHABLE,
                reason=("the function is inherited by a derived contract, where "
                        "its modifiers resolve; measured there"))
        if item.status == UNMODELLED
        and (item.contract, item.function) in inherited_away
        else item
        for item in paths
    ]

    # A proxy delegator's forwarder body (`function mint(...) { delegateAndReturn(); }`)
    # is a stub, not a gap: the delegate link runs the implementation's modelled
    # body in the delegator's own storage. Credit the forwarder and its statements
    # when the link reaches a modelled operation.
    delegated: dict[tuple[str, str], str] = {}
    for link in links:
        if not getattr(link, "delegate", False):
            continue
        callee = targets.get(link.callee)
        model = callee.op_model(link.callee_op) if callee is not None else None
        if model is not None and model.modelled:
            delegated[(link.caller, link.caller_op)] = f"{link.callee}.{link.callee_op}"
    if delegated:
        functions = [
            replace(item, status=MODELLED,
                    reason=("proxy delegator: runs the modelled "
                            f"{delegated[(item.contract, item.name)]} in this "
                            "contract's storage"))
            if item.status == UNMODELLED and (item.contract, item.name) in delegated
            else item
            for item in functions
        ]
        statements = [
            replace(item, status=MODELLED,
                    reason=("statement of a proxy delegator forwarder: it runs "
                            "the modelled implementation in this storage"))
            if item.status == UNMODELLED and (item.contract, item.function) in delegated
            else item
            for item in statements
        ]

    # A link replaces the unresolved edge it resolves: the composition runs the
    # callee, so the original EXTERNAL/LINKED edge is the same call site measured
    # twice. Leaving it in the ledger reported a call the composition models as a
    # permanent gap, which made every linked protocol read INCOMPLETE.
    resolved_keys: set[tuple[str, str, str, str]] = set()
    for link in links:
        if link.caller not in targets or link.callee not in targets:
            continue
        resolved_keys.add((link.caller, link.caller_op, link.callee,
                           link.callee_op))
        # A source that deploys a child names it ``T#2``; the edge records the
        # *declared* type ``T``. Both are the same call site.
        resolved_keys.add((link.caller, link.caller_op,
                           link.callee.split("#")[0], link.callee_op))
    if resolved_keys:
        edges = [e for e in edges
                 if (e.caller, e.caller_op, e.callee, e.callee_op)
                 not in resolved_keys]

    link_by_key: dict[tuple[str, str, str], Any] = {}
    for link in links:
        if _link_names_a_struct(link, tree):
            # ``Type({...})`` / ``Type(...)`` is a struct literal, not a call to
            # a function of ``link.callee`` -- a false link, not a gap.
            continue
        link_by_key[(link.caller, link.caller_op, link.callee_op)] = link
        callee = targets.get(link.callee)
        model = callee.op_model(link.callee_op) if callee is not None else None
        getter = bool(callee is not None and link.callee_op
                      in getattr(callee.contract, "state_vars", ()))
        status = MODELLED if (model is not None and model.modelled) or getter else UNMODELLED
        reason = ("declared link to a modelled operation"
                  if model is not None and model.modelled else
                  f"public state-variable getter {link.callee}.{link.callee_op}"
                  if getter else
                  f"link target {link.callee}.{link.callee_op} is not modelled")
        if link.caller not in targets or link.callee not in targets:
            status = UNMODELLED
            reason = "link names a contract outside the composed set"
        edges.append(CallEdgeCoverage(
            caller=link.caller, caller_op=link.caller_op,
            callee=link.callee, callee_op=link.callee_op,
            status=status, reachable=True, reason=reason,
            evidence=f"link {link.caller}.{link.caller_op} -> "
                     f"{link.callee}.{link.callee_op}",
            kind=getattr(link, "kind", "link"),
        ))

    resolved: list[CallEdgeCoverage] = []
    for edge in edges:
        if _is_actor_callback(edge):
            # ``msg.sender.call{value: x}("")`` runs code the actor chose. The
            # model does not guess which contract that is: it explores a bounded
            # re-entry into the protocol's own operations and moves the value.
            resolved.append(CallEdgeCoverage(
                caller=edge.caller, caller_op=edge.caller_op,
                callee=edge.callee, callee_op=edge.callee_op,
                status=MODELLED, reachable=edge.reachable,
                reason=("actor-controlled callback: modelled as a bounded "
                        "re-entry and the value transfer"),
                evidence=edge.evidence, kind="actor-callback",
            ))
            continue
        if edge.status == EXTERNAL and _caller_chosen_receiver(
                _caller_functions(targets.get(edge.caller), edge.caller_op),
                edge.callee):
            # The receiver is one of the calling function's own parameters, so
            # the caller decides what code runs there. The executor models that
            # as a bounded re-entry at the call point; the ledger must agree, or
            # a caller-chosen hook reads as a permanent gap (the DVDF
            # Unstoppable ``receiver.onFlashLoan``).
            resolved.append(CallEdgeCoverage(
                caller=edge.caller, caller_op=edge.caller_op,
                callee=edge.callee, callee_op=edge.callee_op,
                status=MODELLED, reachable=edge.reachable,
                reason=("receiver is a caller-supplied parameter: the actor "
                        "chooses the callee, modelled as a bounded callback "
                        "(re-entry) at the call point"),
                evidence=edge.evidence, kind="actor-callback",
            ))
            continue
        if edge.status in (EXTERNAL, LINKED):
            # ``Base(address(this)).pay()`` dispatches virtually on the caller
            # object, so the caller's own implementation runs. The composition
            # resolves that receiver at run time and applies the state change,
            # so the edge is covered. A lone contract's ledger keeps the gap:
            # without the callee surface nothing moves the state.
            caller_target = targets.get(edge.caller)
            if caller_target is not None and _self_dispatch(
                    edge.caller, edge.callee, edge.callee_op, caller_target):
                resolved.append(CallEdgeCoverage(
                    caller=edge.caller, caller_op=edge.caller_op,
                    callee=edge.caller, callee_op=edge.callee_op,
                    status=MODELLED, reachable=edge.reachable,
                    reason=("virtual self-dispatch: the caller's own "
                            "implementation runs"),
                    evidence=edge.evidence, kind="virtual-self-dispatch",
                ))
                continue
            link = link_for(edge)
            implementation = (_composed_implementation(
                targets, edge.callee, edge.callee_op)
                if link is None and edge.status == LINKED else None)
            if implementation is not None:
                # The composition resolves the receiver the way the executor
                # does -- from its live state, else from its *declared type* --
                # so a ``LINKED`` edge whose type names exactly one composed
                # contract runs that contract's operation and is measured by
                # that contract's own ledger. A type naming two implementations
                # is ambiguity and stays a gap, and so does an unmodelled body.
                resolved.append(CallEdgeCoverage(
                    caller=edge.caller, caller_op=edge.caller_op,
                    callee=implementation, callee_op=edge.callee_op,
                    status=MODELLED, reachable=edge.reachable,
                    reason=(f"composed contract {implementation} runs this call "
                            "(declared type resolved to one implementation); "
                            "its code is measured by its own ledger"),
                    evidence=edge.evidence, kind="composed-link",
                ))
                continue
            if (link is None and edge.status == LINKED
                    and edge.callee_op in ("fallback", "receive")):
                # A creation (``new T(...)``) names its type and runs its
                # constructor; there is no call to link. The edge records the
                # type's fallback, which the composition runs from the callee's
                # own ledger, so the single-contract ``LINKED`` status cannot
                # stand here. A *call* through a declared type still needs its
                # declared link: the link names which operation and how the
                # parameters map, and without it the edge stays a named gap.
                callee = targets.get(edge.callee)
                model = (callee.op_model(edge.callee_op)
                         if callee is not None else None)
                if callee is not None and (model is None or model.modelled):
                    resolved.append(CallEdgeCoverage(
                        caller=edge.caller, caller_op=edge.caller_op,
                        callee=edge.callee, callee_op=edge.callee_op,
                        status=MODELLED, reachable=edge.reachable,
                        reason=(f"composed contract {edge.callee} runs this call; "
                                "its code is measured by its own ledger"),
                        evidence=edge.evidence, kind="composed-link",
                    ))
                    continue
            if link is not None:
                callee = targets.get(link.callee)
                model = callee.op_model(link.callee_op) if callee is not None else None
                getter = bool(callee is not None and link.callee_op
                              in getattr(callee.contract, "state_vars", ()))
                if (model is not None and model.modelled) or getter:
                    resolved.append(CallEdgeCoverage(
                        caller=edge.caller, caller_op=edge.caller_op,
                        callee=link.callee, callee_op=link.callee_op,
                        status=MODELLED, reachable=edge.reachable,
                        reason=("external edge resolved by a declared link"
                                if model is not None and model.modelled else
                                f"external edge resolved by a public getter "
                                f"{link.callee}.{link.callee_op}"),
                        evidence=edge.evidence, kind="resolved-link",
                    ))
                    continue
        resolved.append(edge)

    # The callgraph reads the receiver's *declared type*, while the model records
    # the receiver *variable*; both describe the same call site. A call the model
    # itself modelled (a native value transfer, a getter read) must not reappear
    # as an unresolved gap through the coarse callgraph edge. Count the modelled
    # edges per key so an extra, genuinely unmodelled call still keeps its gap.
    modelled_count: Counter = Counter()
    receiver_cache: dict[str, dict[str, str]] = {}

    def declared_type(caller: str, callee: str) -> str:
        if caller not in receiver_cache:
            surface = surfaces.get(caller) or getattr(
                targets.get(caller), "contract", None)
            receiver_cache[caller] = (
                receiver_contracts(surface, surfaces) if surface is not None else {})
        return receiver_cache[caller].get(str(callee), str(callee))

    for e in resolved:
        if e.status == MODELLED:
            modelled_count[(e.caller, e.caller_op, e.callee_op,
                            declared_type(e.caller, e.callee))] += 1
    if modelled_count:
        kept: list[CallEdgeCoverage] = []
        consumed: Counter = Counter()
        for e in resolved:
            if e.status == MODELLED:
                kept.append(e)
                continue
            key = (e.caller, e.caller_op, e.callee_op,
                   declared_type(e.caller, e.callee))
            if modelled_count.get(key, 0) > consumed[key]:
                consumed[key] += 1
                continue
            kept.append(e)
        resolved = kept

    if graph is not None:
        # The callgraph reads receiver names from stripped text, so it sees
        # ``creator.send`` where the model recorded ``proposals[i].creator.send``
        # and already proved it is a native payment. A coarse gap for a call the
        # model itself modelled is a duplicate, not a gap; a call the model did
        # not record stays one.
        modelled = [(e.caller, e.caller_op, e.callee_op, str(e.callee))
                    for e in resolved if e.status == MODELLED]

        def already_modelled(item: Mapping[str, Any]) -> bool:
            receiver = str(item.get("receiver", ""))
            return any(
                caller == item.get("caller")
                and caller_op == item.get("caller_op")
                and callee_op == item.get("callee_op")
                and (recorded == receiver or recorded.endswith("." + receiver))
                for caller, caller_op, callee_op, recorded in modelled
            )

        for item in getattr(graph, "unresolved", ()) or ():
            if already_modelled(item):
                continue
            caller = str(item.get("caller", ""))
            receiver = str(item.get("receiver", ""))
            op = str(item.get("callee_op", ""))
            caller_surface = getattr(targets.get(caller), "contract", None)
            fns: list = []
            if caller_surface is not None:
                fns = [f for f in caller_surface.functions
                       if f.name == item.get("caller_op")]
            delegate_target = ""
            if op == "delegatecall" and tree:
                delegate_target = (_delegate_target(caller, tree)
                                   or _delegate_by_interface(caller, tree))
            if delegate_target:
                # The caller is a proxy whose implementation slot names a
                # contract in the tree. The caller's own forward is modelled,
                # and the target's code is covered by its own contract's
                # coverage -- so the forward is not a gap in this contract's
                # ledger. An unknown or ambiguous slot still falls through to
                # the gap below.
                resolved.append(CallEdgeCoverage(
                    caller=caller, caller_op=str(item.get("caller_op", "")),
                    callee=delegate_target, callee_op="*", status=MODELLED,
                    reachable=True,
                    reason=(f"proxy delegatecall to {delegate_target} (in the "
                            "tree): the forward is modelled and the target's "
                            "code is covered by its own contract's ledger"),
                    evidence="callgraph unresolved (proxy to in-tree target)",
                    kind="delegate-proxy"))
                continue
            if (_caller_chosen_receiver(fns, receiver)
                    or _stored_actor_receiver(
                        receiver,
                        getattr(targets.get(caller), 'actor_chosen_slots',
                                frozenset()))):
                # The executor models exactly this: when the parameter holds the
                # actor's address the call is a bounded re-entry at the call
                # point, and the actor may run any operation it can afford. The
                # branch where the parameter names a stranger is a path-level
                # outcome, not a coverage gap -- so the two must agree.
                resolved.append(CallEdgeCoverage(
                    caller=caller, caller_op=str(item.get("caller_op", "")),
                    callee=receiver, callee_op=op, status=MODELLED, reachable=True,
                    reason=("receiver is a caller-supplied parameter: the actor "
                            "chooses the callee, modelled as a bounded callback "
                            "(re-entry) at the call point"),
                    evidence="callgraph unresolved (actor-chosen receiver)",
                    kind="actor-callback"))
                continue
            if _read_only_external(receiver, op, caller_surface, surfaces, fns):
                # A view function or public getter cannot change state, and the
                # model already binds its return as a bounded opaque input, so the
                # edge is covered -- not a state-search gap.
                resolved.append(CallEdgeCoverage(
                    caller=caller, caller_op=str(item.get("caller_op", "")),
                    callee=receiver, callee_op=op, status=MODELLED, reachable=True,
                    reason=("read-only external call: a view/getter cannot change "
                            "state; its return is a bounded opaque input, not a "
                            "state-search gap"),
                    evidence="callgraph unresolved (read-only)",
                    kind="external-read"))
                continue
            if _canonical_pure_library(receiver, op):
                # ``Math.mulDiv``/``min``/``max`` are computed exactly by the
                # synthesiser and ``MerkleProof.verify`` returns a boolean the
                # model binds as a bounded input. Both ARE covered, so counting
                # them as unresolved call edges under-reported coverage -- the
                # ledger said "gap" for a call the model handles. ``deployer.deploy``
                # (a real external contract) is deliberately not matched.
                resolved.append(CallEdgeCoverage(
                    caller=caller, caller_op=str(item.get("caller_op", "")),
                    callee=receiver, callee_op=op, status=MODELLED, reachable=True,
                    reason=("canonical pure library call: a Math helper is "
                            "computed exactly and MerkleProof returns a bounded "
                            "boolean -- covered by the model, not a gap"),
                    evidence="callgraph unresolved (canonical pure library)",
                    kind="library-pure"))
                continue
            if (receiver in ("revert", "try")
                    or receiver.startswith(("revert ", "revert.", "try "))):
                # ``revert Lib.Err(x)`` / a ``try`` head names a custom error or a
                # construct, not a state-moving call: the branch aborts (or the
                # call is the ``try`` target's own edge, counted there), so the
                # receiver is not a gap the model left unread.
                resolved.append(CallEdgeCoverage(
                    caller=caller, caller_op=str(item.get("caller_op", "")),
                    callee=receiver, callee_op=op, status=MODELLED, reachable=True,
                    reason=("a revert/try head names a custom error, not a state "
                            "change; no callee code runs and no state moves"),
                    evidence="callgraph unresolved (revert/try head)",
                    kind="revert-head"))
                continue
            library_surface = (surfaces.get(receiver)
                               if hasattr(surfaces, "get") else None)
            if getattr(library_surface, "kind", "") == "library":
                # A call into a library the tree carries (``LoanMath.f``,
                # ``PriceMath.f``) is normalised by the synthesiser (the ``Lib.``
                # prefix stripped, the helper merged and inlined), so the value is
                # covered -- counting it as an unresolved receiver under-reported
                # coverage. A helper too complex to inline leaves its *operation*
                # an unmodelled function, which stays a gap on its own.
                resolved.append(CallEdgeCoverage(
                    caller=caller, caller_op=str(item.get("caller_op", "")),
                    callee=receiver, callee_op=op, status=MODELLED, reachable=True,
                    reason=("call into an in-tree library: its helper is merged and "
                            "inlined by the model, so the value is covered, not a gap"),
                    evidence="callgraph unresolved (in-tree library)",
                    kind="library"))
                continue
            impl = _composed_implementation(targets, receiver, op)
            if impl is not None:
                resolved.append(CallEdgeCoverage(
                    caller=caller, caller_op=str(item.get("caller_op", "")),
                    callee=impl, callee_op=op, status=MODELLED, reachable=True,
                    reason=(f"declared type {receiver} resolves to the one composed "
                            f"implementation {impl}, whose {op} the model reads"),
                    evidence="callgraph unresolved (composed implementation)",
                    kind="composed-link"))
                continue
            rs = (tree or {}).get(receiver) if tree else None
            if rs is not None:
                type_names = {s[0] for s in (getattr(rs, "structs", ()) or ())}
                type_names |= {s[0] for s in (getattr(rs, "file_structs", ()) or ())}
                type_names |= {e[0] for e in (getattr(rs, "enums", ()) or ())}
                if op in type_names:
                    resolved.append(CallEdgeCoverage(
                        caller=caller, caller_op=str(item.get("caller_op", "")),
                        callee=receiver, callee_op=op, status=MODELLED, reachable=True,
                        reason=("a struct literal / enum type of the receiver, not a "
                                "call: a type name carries no state change"),
                        evidence="callgraph unresolved (type name)", kind="type-name"))
                    continue
            resolved.append(CallEdgeCoverage(
                caller=caller,
                caller_op=str(item.get("caller_op", "")),
                callee=receiver,
                callee_op=op,
                status=UNMODELLED, reachable=True,
                reason=str(item.get("reason", "receiver could not be resolved")),
                evidence="callgraph unresolved", kind="unresolved",
            ))

    if not any(item.reachable and item.status != MODELLED for item in functions):
        notes = [note for note in notes
                 if not note.startswith("at least one reachable function")]
    if not any(edge.status == EXTERNAL for edge in resolved):
        notes = [note for note in notes
                 if "external calls are unresolved" not in note]

    cov = ModelCoverage(
        contracts=tuple(sorted(set(contracts))),
        functions=tuple(functions),
        statements=tuple(statements),
        call_edges=tuple(resolved),
        paths=tuple(paths),
        creations=tuple(_dedupe_creations(creations)),
        notes=tuple(dict.fromkeys(notes)),
    )
    if not cov.complete:
        cov.notes = cov.notes + (cov.block_message(),)
    return cov
