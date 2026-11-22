"""Infer cross-contract call edges from source, without pretending to be a compiler.

The protocol composer needs to know that ``Vault.deposit`` calls
``Token.mint``. A real compiler answers that from types; this module answers it
from the stripped function bodies with two rules:

* an explicit receiver type -- ``IERC20(token).transfer(...)`` or
  ``Token(token).mint(...)`` -- names the callee contract;
* a bare receiver -- ``token.mint(...)`` -- is resolved only when exactly one
  known contract exposes that function. An ambiguous receiver is reported as
  unresolved, never guessed.

Deployments (``new Helper()``) are recorded separately: a constructor is not a
modelled operation, so it does not become a link. Every inference is a lead; the
operator can still override it with an explicit ``Link``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .solidity import ContractSurface

_RECEIVER_CALL = re.compile(
    r"\b([A-Za-z_]\w*)\s*(?:\([^;{}]*\))?\s*\.\s*([A-Za-z_]\w*)\s*(?:\{[^}]*\})?\s*\(")
_NEW = re.compile(r"\bnew\s+([A-Za-z_]\w*)\s*\(")
_IGNORED_RECEIVERS = frozenset({
    "msg", "block", "tx", "abi", "super", "this", "address", "type", "payable",
    "string", "bytes", "uint", "int", "bool", "keccak256", "sha256", "ecrecover",
})


@dataclass(frozen=True)
class CallEdge:
    caller: str
    caller_op: str
    callee: str
    callee_op: str
    evidence: str
    kind: str = "inferred"

    def to_dict(self) -> dict:
        return {"caller": self.caller, "caller_op": self.caller_op,
                "callee": self.callee, "callee_op": self.callee_op,
                "evidence": self.evidence, "kind": self.kind}


@dataclass
class CallGraph:
    edges: tuple[CallEdge, ...] = ()
    deployments: tuple[dict, ...] = ()
    unresolved: tuple[dict, ...] = ()
    notes: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {"edges": [e.to_dict() for e in self.edges],
                "deployments": list(self.deployments),
                "unresolved": list(self.unresolved),
                "notes": list(self.notes)}


def _known_ops(contracts: dict[str, ContractSurface]) -> dict[str, set[str]]:
    return {name: {f.name for f in surface.functions if f.externally_callable}
            for name, surface in contracts.items()}


def infer_calls(contracts: dict[str, ContractSurface]) -> CallGraph:
    """Infer call edges among the supplied contracts, resolving only uniquely."""
    known_ops = _known_ops(contracts)
    by_op: dict[str, list[str]] = {}
    for contract, ops in known_ops.items():
        for op in ops:
            by_op.setdefault(op, []).append(contract)

    edges: list[CallEdge] = []
    deployments: list[dict] = []
    unresolved: list[dict] = []
    seen: set[tuple[str, str, str, str]] = set()
    for caller, surface in sorted(contracts.items()):
        for func in surface.functions:
            if not func.externally_callable:
                continue
            body = func.body
            for match in _RECEIVER_CALL.finditer(body):
                receiver, op = match.group(1), match.group(2)
                if receiver in _IGNORED_RECEIVERS:
                    continue
                callee = ""
                evidence = f"{caller}.{func.name}: {receiver}.{op}()"
                if receiver in contracts:
                    callee = receiver
                elif len(by_op.get(op, [])) == 1:
                    callee = by_op[op][0]
                if not callee or callee == caller:
                    if callee == caller:
                        continue
                    unresolved.append({"caller": caller, "caller_op": func.name,
                                       "receiver": receiver, "callee_op": op,
                                       "reason": "receiver cannot be resolved to one known contract"})
                    continue
                key = (caller, func.name, callee, op)
                if key in seen:
                    continue
                seen.add(key)
                edges.append(CallEdge(caller, func.name, callee, op, evidence))
            for match in _NEW.finditer(body):
                deployments.append({"caller": caller, "caller_op": func.name,
                                    "contract": match.group(1),
                                    "evidence": f"{caller}.{func.name}: new {match.group(1)}()"})
    notes: list[str] = []
    if unresolved:
        notes.append(f"{len(unresolved)} call receiver(s) could not be resolved uniquely")
    if deployments:
        notes.append(f"{len(deployments)} deployment(s) recorded; constructors are not "
                     "modelled operations, so they are not links")
    return CallGraph(tuple(edges), tuple(deployments), tuple(unresolved), tuple(notes))
