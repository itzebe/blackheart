"""Derive the invariants a contract's own AST implies.

The surface-level harness asks "does a getter exist?". The AST answers the
stronger question: "does this contract write a supply/balance/owner state
variable, and is there a getter that reads it?" A property is derived only
when the state variable, its writer, and a getter all exist; a getter name
alone is not enough.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

_SUPPLY = ("totalSupply", "_totalSupply", "supply", "_supply")
_BALANCES = ("balanceOf", "_balances", "balances")
_OWNER = ("owner", "_owner", "admin", "_admin", "governance")


@dataclass(frozen=True)
class PropertySpec:
    """One invariant the source structure implies, with its evidence."""

    kind: str  # "supply-conservation" | "owner-unchanged"
    state_var: str
    getter: str
    writers: tuple[str, ...] = ()
    evidence: str = ""

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "state_var": self.state_var,
            "getter": self.getter,
            "writers": list(self.writers),
            "evidence": self.evidence,
        }


def _walk(node: Any, visit) -> None:
    if isinstance(node, dict):
        visit(node)
        for value in node.values():
            _walk(value, visit)
    elif isinstance(node, list):
        for value in node:
            _walk(value, visit)


def _contracts(ast: Any) -> list[dict]:
    out: list[dict] = []

    def visit(node: dict) -> None:
        if node.get("nodeType") == "ContractDefinition":
            out.append(node)

    _walk(ast, visit)
    return out


def _state_vars(contract: dict) -> list[dict]:
    return [node for node in contract.get("nodes") or []
            if isinstance(node, dict)
            and node.get("nodeType") == "VariableDeclaration"
            and node.get("stateVariable")]


def _type_text(node: dict) -> str:
    return ((node.get("typeDescriptions") or {}).get("typeString") or "")


def _is_supply(node: dict) -> bool:
    return node.get("name") in _SUPPLY and "uint" in _type_text(node).lower()


def _is_balances(node: dict) -> bool:
    text = _type_text(node).replace(" ", "").lower()
    return node.get("name") in _BALANCES and text.startswith("mapping(address=>")


def _is_owner(node: dict) -> bool:
    return node.get("name") in _OWNER and "address" in _type_text(node).lower()


def _getter(contract: dict, var: dict) -> str:
    if var.get("visibility") == "public":
        return str(var.get("name") or "")
    var_id = int(var.get("id") or 0)
    wanted = str(var.get("name") or "").lstrip("_")
    candidates: list[str] = []
    for node in contract.get("nodes") or []:
        if not isinstance(node, dict) or node.get("nodeType") != "FunctionDefinition":
            continue
        if node.get("stateMutability") not in ("view", "pure") or not node.get("body"):
            continue
        if var_id in _identifiers(node.get("body")):
            candidates.append(str(node.get("name") or ""))
    for name in candidates:
        if name.lstrip("_") == wanted:
            return name
    return candidates[0] if candidates else ""


def _identifiers(node: Any) -> list[int]:
    out: list[int] = []

    def visit(item: dict) -> None:
        if item.get("nodeType") == "Identifier" and item.get("referencedDeclaration"):
            out.append(int(item["referencedDeclaration"]))

    _walk(node, visit)
    return out


def _writers(contract: dict) -> dict[int, set[str]]:
    out: dict[int, set[str]] = {}
    for node in contract.get("nodes") or []:
        if not isinstance(node, dict) or node.get("nodeType") != "FunctionDefinition":
            continue
        body = node.get("body")
        if not body:
            continue

        def visit(item: dict, name: str = str(node.get("name") or "<fallback>")) -> None:
            if item.get("nodeType") in ("Assignment", "UnaryOperation"):
                lhs = item.get("leftHandSide") or item.get("subExpression") or {}
                for declaration in _identifiers(lhs):
                    out.setdefault(declaration, set()).add(name)

        _walk(body, visit)
    return out


def derive_properties(ast: Any, contract: str = "") -> list[PropertySpec]:
    """Return the supply/owner invariants the AST actually implies."""
    contracts = _contracts(ast)
    if contract:
        exact = [node for node in contracts if node.get("name") == contract]
        contracts = exact or contracts
    out: list[PropertySpec] = []
    for node in contracts:
        variables = _state_vars(node)
        writers = _writers(node)
        supply = next((var for var in variables if _is_supply(var)), None)
        balances = next((var for var in variables if _is_balances(var)), None)
        if supply and balances:
            touched = sorted(writers.get(int(supply.get("id") or 0), set())
                             | writers.get(int(balances.get("id") or 0), set()))
            getter = _getter(node, supply)
            if touched and getter:
                out.append(PropertySpec(
                    "supply-conservation", str(supply.get("name") or ""), getter,
                    tuple(touched),
                    f"{node.get('name')}.{supply.get('name')}"))
        owner = next((var for var in variables if _is_owner(var)), None)
        if owner:
            touched = sorted(writers.get(int(owner.get("id") or 0), set()))
            getter = _getter(node, owner)
            if touched and getter:
                out.append(PropertySpec(
                    "owner-unchanged", str(owner.get("name") or ""), getter,
                    tuple(touched),
                    f"{node.get('name')}.{owner.get('name')}"))
    return out
