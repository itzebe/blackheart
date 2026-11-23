"""A small, conservative call graph over the Go scanner's surface.

A Cosmos message handler usually does not write state itself. It delegates to a
keeper, and the keeper writes the store. Judging only the handler body therefore
reports "no write" for the exact code path an attacker reaches.

This module resolves the calls the scanner already recorded:

  * ``s.keeper.CreatePool(...)`` where ``keeper`` is a field of the handler's
    receiver type,
  * ``k.Set(...)`` where ``k`` is the receiver variable,
  * an unqualified ``helper(...)`` in the same package,

and follows the resolved methods to a bounded depth. Interface fields are
resolved only when exactly one concrete implementation in the same package
declares the method; two candidates are reported as ambiguous, never guessed.

It is not a Go type checker. It does not resolve cross-package imports, embedded
interfaces, generics or method values. Every call it cannot resolve is recorded
as unresolved so the report can say what it did not follow.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional

from .golang import GoFunction, GoSurfaceReport, GoType

#: A direct store/account write, kept in one place so the rules and the Cosmos
#: surface cannot drift.
STATE_WRITE_PATTERN = (
    r"\.Set\(|\.SetParams\(|SendCoins|MintCoins|BurnCoins|Delegate\(|"
    r"Undelegate\(|Redelegate\(|SetValidator|SetAccount|"
    r"\b[A-Za-z_]\w*\.(?:authority|params|store|state)\s*="
)

#: A signer/authority check. A bare `msg.sender` is not a Go guard; these are
#: the Cosmos forms.
AUTHORITY_GUARD_PATTERN = (
    r"govauth\.Assert\s*\(|ValidateBasic\s*\(|GetSigners\s*\(|"
    r"CheckAuthority\s*\(|authz|"
    r"(?:if|require|ensure)\s+[^;{]{0,240}"
    r"(?:Authority|GetAuthority|Sender|Creator|Owner|FromAddress)"
    r"\s*(?:!=|==|<=|>=|<|>)|"
    r"(?:if|require|ensure)\s+[^;{]{0,240}(?:!=|==)\s*[^;{]{0,80}"
    r"(?:Authority|GetAuthority|Sender|Creator|Owner|FromAddress)"
)

_RECEIVER = re.compile(r"^\s*func\s*\(\s*([A-Za-z_]\w*)\s+([^)]*)\)")
_QUALIFIED = re.compile(r"^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*$")


@dataclass(frozen=True)
class GoCallEdge:
    caller: GoFunction
    expression: str
    callee: Optional[GoFunction] = None
    kind: str = "unresolved"       # method | interface | package | unresolved
    detail: str = ""


@dataclass(frozen=True)
class GoCallSummary:
    resolved: int = 0
    unresolved: int = 0
    delegated_writes: tuple[tuple[str, str, str, int], ...] = ()
    unresolved_dispatches: tuple[tuple[str, str], ...] = ()

    def to_dict(self) -> dict:
        return {
            "resolved": self.resolved,
            "unresolved": self.unresolved,
            "delegated_writes": [
                {"handler": h, "callee": c, "path": p, "line": n}
                for h, c, p, n in self.delegated_writes
            ],
            "unresolved_dispatches": [
                {"handler": h, "expression": e}
                for h, e in self.unresolved_dispatches
            ],
        }


def _norm_type(raw: str) -> str:
    raw = raw.strip().split()[0] if raw.strip() else ""
    raw = raw.replace("*", "").replace("[]", "")
    if "." in raw:
        raw = raw.rsplit(".", 1)[-1]
    return raw


def _entrypoint(func: GoFunction) -> bool:
    """A message/consensus entry point, not a keeper implementation."""
    if any(x in func.receiver for x in ("MsgServer", "msgServer", "msg_server")):
        return True
    return func.name in {
        "AnteHandle", "BeginBlock", "EndBlock", "InitGenesis", "ExportGenesis",
        "PrepareProposal", "ProcessProposal", "ValidateBasic", "GetSigners",
    }


def _receiver_var(func: GoFunction) -> tuple[str, str]:
    m = _RECEIVER.match(func.signature)
    if not m:
        return "", _norm_type(func.receiver)
    return m.group(1), _norm_type(m.group(2))


def _field_types(types: tuple[GoType, ...]) -> dict[tuple[str, str], dict[str, str]]:
    out: dict[tuple[str, str], dict[str, str]] = {}
    for typ in types:
        fields: dict[str, str] = {}
        for line in typ.fields:
            line = line.split("//", 1)[0].strip()
            if "`" in line:
                line = line.split("`", 1)[0].strip()
            parts = line.split()
            if len(parts) >= 2:
                fields[parts[0]] = _norm_type(parts[1])
            elif len(parts) == 1:
                name = _norm_type(parts[0])
                fields[name] = name
        out[(typ.package, typ.name)] = fields
    return out


class GoCallGraph:
    """Resolve the calls in a :class:`GoSurfaceReport` without guessing types."""

    def __init__(self, report: GoSurfaceReport) -> None:
        self.report = report
        self.methods: dict[tuple[str, str, str], list[GoFunction]] = {}
        self.functions: dict[tuple[str, str], list[GoFunction]] = {}
        self.types: dict[tuple[str, str], GoType] = {}
        for pkg in report.packages:
            for typ in pkg.types:
                self.types[(pkg.name, typ.name)] = typ
            for func in pkg.functions:
                if func.receiver:
                    self.methods.setdefault(
                        (func.package, _norm_type(func.receiver), func.name), []
                    ).append(func)
                else:
                    self.functions.setdefault((func.package, func.name), []).append(func)
        self.fields = _field_types(tuple(t for p in report.packages for t in p.types))
        self._interfaces = {
            (pkg.name, typ.name)
            for pkg in report.packages for typ in pkg.types if typ.kind == "interface"
        }

    # -- resolution ---------------------------------------------------- #

    def _pick(self, candidates: list[GoFunction]) -> GoFunction:
        # Prefer a real implementation over a public-build stub, but never hide
        # that the stub was the only implementation present.
        return next((c for c in candidates if not c.stub), candidates[0])

    def _interface_impls(self, package: str, method: str) -> list[GoFunction]:
        out: list[GoFunction] = []
        for (pkg, receiver, name), candidates in self.methods.items():
            if pkg != package or name != method or (pkg, receiver) in self._interfaces:
                continue
            out.extend(c for c in candidates if not _entrypoint(c))
        return out

    def resolve(self, func: GoFunction, expression: str) -> GoCallEdge:
        if not _QUALIFIED.match(expression):
            return GoCallEdge(func, expression)
        parts = expression.split(".")
        if len(parts) == 1:
            candidates = self.functions.get((func.package, expression), [])
            if candidates:
                return GoCallEdge(func, expression, self._pick(candidates),
                                  "package", f"{func.package}.{expression}")
            return GoCallEdge(func, expression)

        recv_var, recv_type = _receiver_var(func)
        if parts[0] == recv_var:
            current = recv_type
        else:
            current = self.fields.get((func.package, recv_type), {}).get(parts[0], "")
            if not current:
                return GoCallEdge(func, expression)

        # `s.keeper.CreatePool`: one field hop then the method. A longer chain
        # (`s.keeper.bankKeeper.SendCoins`) is only followed while every hop is a
        # concrete field type we can see.
        for part in parts[1:-1]:
            fields = self.fields.get((func.package, current), {})
            nxt = fields.get(part, "")
            if not nxt:
                return GoCallEdge(
                    func, expression, kind="unresolved",
                    detail=f"field {current}.{part} is not declared in the scanned tree",
                )
            current = nxt

        method = parts[-1]
        candidates = self.methods.get((func.package, current, method), [])
        if candidates:
            return GoCallEdge(func, expression, self._pick(candidates),
                              "method", f"{current}.{method}")
        if (func.package, current) in self._interfaces:
            impls = self._interface_impls(func.package, method)
            if len(impls) == 1:
                impl = impls[0]
                return GoCallEdge(
                    func, expression, impl, "interface",
                    f"{current}.{method} -> {impl.receiver}.{impl.name}"
                    + (" (public-build stub)" if impl.stub else ""),
                )
            if len(impls) > 1:
                return GoCallEdge(
                    func, expression, kind="unresolved",
                    detail=f"{current}.{method} has {len(impls)} concrete candidates",
                )
            return GoCallEdge(
                func, expression, kind="unresolved",
                detail=f"{current}.{method} has no implementation in the scanned tree",
            )
        return GoCallEdge(
            func, expression, kind="unresolved",
            detail=f"{current}.{method} is not declared in the scanned tree",
        )

    def edges(self, func: GoFunction) -> tuple[GoCallEdge, ...]:
        return tuple(self.resolve(func, c) for c in func.calls)

    # -- reachability -------------------------------------------------- #

    def reachable(self, func: GoFunction, *, max_depth: int = 2) -> tuple[GoCallEdge, ...]:
        """Every resolved edge reachable from ``func`` up to ``max_depth``."""
        seen: set[tuple[str, str, str]] = {(func.package, func.receiver, func.name)}
        out: list[GoCallEdge] = []
        frontier = [(func, 0)]
        while frontier:
            current, depth = frontier.pop(0)
            if depth >= max_depth:
                continue
            for edge in self.edges(current):
                out.append(edge)
                if edge.callee is None:
                    continue
                key = (edge.callee.package, edge.callee.receiver, edge.callee.name)
                if key in seen:
                    continue
                seen.add(key)
                frontier.append((edge.callee, depth + 1))
        return tuple(out)

    def delegated_writes(self, func: GoFunction, *, max_depth: int = 2) -> tuple[GoFunction, ...]:
        out: list[GoFunction] = []
        for edge in self.reachable(func, max_depth=max_depth):
            callee = edge.callee
            if callee is None or callee.stub:
                continue
            if re.search(STATE_WRITE_PATTERN, callee.body):
                out.append(callee)
        return tuple(out)

    def delegated_guards(self, func: GoFunction, *, max_depth: int = 2) -> tuple[GoFunction, ...]:
        out: list[GoFunction] = []
        for edge in self.reachable(func, max_depth=max_depth):
            callee = edge.callee
            if callee is None or callee.stub:
                continue
            if re.search(AUTHORITY_GUARD_PATTERN, callee.body):
                out.append(callee)
        return tuple(out)

    def summary(self, *, max_items: int = 40) -> GoCallSummary:
        resolved = unresolved = 0
        writes: list[tuple[str, str, str, int]] = []
        missing: list[tuple[str, str]] = []
        for func in self.report.functions:
            if func.stub:
                continue
            for edge in self.edges(func):
                if edge.callee is not None:
                    resolved += 1
                else:
                    unresolved += 1
                    if (func.is_handler and not func.is_consensus
                            and edge.detail and len(missing) < max_items):
                        missing.append((func.name, edge.expression))
            if func.is_handler and not func.is_consensus:
                for callee in self.delegated_writes(func):
                    if len(writes) < max_items:
                        writes.append((func.name, f"{callee.receiver}.{callee.name}",
                                       callee.path, callee.line))
        return GoCallSummary(
            resolved=resolved,
            unresolved=unresolved,
            delegated_writes=tuple(writes),
            unresolved_dispatches=tuple(missing),
        )
