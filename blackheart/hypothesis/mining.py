"""Mine falsifiable invariants from a recovered Solidity surface.

A hypothesis is only useful if it names the state it protects, the attacker
outcome it would produce, and the source line that made it plausible. These
miners are deliberately conservative: every result is a *lead* with a heuristic
confidence, never a finding, and a surface with no matching shape produces
nothing rather than a generic warning.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable

from ..ingest.solidity import ContractSurface, FunctionSurface


@dataclass(frozen=True)
class MinedInvariant:
    kind: str
    statement: str
    source: str
    line: int
    confidence: str
    attacker_outcome: str
    evidence: str
    levers: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "kind": self.kind, "statement": self.statement, "source": self.source,
            "line": self.line, "confidence": self.confidence,
            "attacker_outcome": self.attacker_outcome,
            "evidence": self.evidence, "levers": list(self.levers),
        }


def _has(surface: ContractSurface, *needles: str) -> bool:
    lower = {v.lower() for v in surface.state_vars}
    return any(any(n in value for n in needles) for value in lower)


def _functions(surface: ContractSurface, *names: str) -> tuple[FunctionSurface, ...]:
    wanted = {n.lower() for n in names}
    return tuple(f for f in surface.functions if f.name.lower() in wanted)


def _line_for(surface: ContractSurface, *names: str) -> int:
    for fn in _functions(surface, *names):
        return fn.line
    return surface.line


def _has_modifier(fn: FunctionSurface, *names: str) -> bool:
    wanted = {n.lower() for n in names}
    return any(m.lower() in wanted for m in fn.modifiers)


def _conservation(surface: ContractSurface) -> list[MinedInvariant]:
    if not _has(surface, "total", "supply") or not _has(surface, "balance", "bal"):
        return []
    return [MinedInvariant(
        kind="conservation",
        statement="the sum of tracked balances equals the tracked total supply",
        source=surface.path,
        line=_line_for(surface, "deposit", "mint", "stake", "withdraw", "burn"),
        confidence="medium",
        attacker_outcome="receive more assets than entitled or make another user absorb the loss",
        evidence=f"state variables {surface.state_vars!r} pair a total with a balance map",
        levers=("accounting", "state-machine"),
    )]


def _authorization(surface: ContractSurface) -> list[MinedInvariant]:
    if not _has(surface, "owner", "admin", "governance", "authority"):
        return []
    setters = tuple(
        f for f in surface.functions
        if f.state_changing and re.search(r"\b(owner|admin|governance|authority)\b", f.body)
    )
    if not setters:
        return []
    fn = setters[0]
    guarded = _has_modifier(fn, "onlyOwner", "onlyAdmin", "onlyGovernance") or bool(
        re.search(r"require\s*\([^)]*msg\.sender", fn.body))
    return [MinedInvariant(
        kind="authorization",
        statement="only the current owner/admin can change the privileged state",
        source=surface.path,
        line=fn.line,
        confidence="high" if guarded else "medium",
        attacker_outcome="bypass a restriction or take control of the protocol",
        evidence=f"{fn.name} writes a privileged state variable; guard={guarded}",
        levers=("authorization",),
    )]


def _one_shot(surface: ContractSurface) -> list[MinedInvariant]:
    names = ("used", "claimed", "initialized", "status", "executed", "filled", "nonce")
    if not _has(surface, *names):
        return []
    return [MinedInvariant(
        kind="one-shot",
        statement="a one-shot state flag cannot be consumed twice",
        source=surface.path,
        line=_line_for(surface, "claim", "execute", "fill", "initialize", "deposit"),
        confidence="medium",
        attacker_outcome="replay a prior authorization or claim the same value twice",
        evidence=f"state variables include a one-shot-looking flag: {surface.state_vars!r}",
        levers=("state-machine", "authorization"),
    )]


def _deadline(surface: ContractSurface) -> list[MinedInvariant]:
    timed = tuple(
        f for f in surface.functions
        if f.state_changing and re.search(r"block\.timestamp|deadline|expiry|validUntil", f.body)
    )
    if not timed:
        return []
    fn = timed[0]
    return [MinedInvariant(
        kind="deadline",
        statement="an action outside its declared time window is rejected",
        source=surface.path,
        line=fn.line,
        confidence="low",
        attacker_outcome="execute a stale authorization after its window",
        evidence=f"{fn.name} reads a timestamp/deadline",
        levers=("ordering-timing", "authorization"),
    )]


def _reentrancy(surface: ContractSurface) -> list[MinedInvariant]:
    for fn in surface.functions:
        if not fn.state_changing:
            continue
        external = re.search(r"\.(call|transfer|send|transferFrom|safeTransfer)\s*[({]", fn.body)
        write = re.search(r"(?:\+=|-=|=)\s*[^=]", fn.body)
        if external and write:
            return [MinedInvariant(
                kind="reentrancy",
                statement="state is finalised before an external call can re-enter",
                source=surface.path,
                line=fn.line,
                confidence="low",
                attacker_outcome="repeat a withdrawal or double-count a balance",
                evidence=f"{fn.name} contains an external value call and a state write",
                levers=("reentrancy", "ordering-timing"),
            )]
    return []


def mine_invariants(surface: ContractSurface) -> tuple[MinedInvariant, ...]:
    """Return every invariant the surface shape makes plausible."""
    out: list[MinedInvariant] = []
    for miner in (_conservation, _authorization, _one_shot, _deadline, _reentrancy):
        out.extend(miner(surface))
    rank = {"high": 0, "medium": 1, "low": 2}
    return tuple(sorted(out, key=lambda i: (rank.get(i.confidence, 9), i.line, i.kind)))


def mine_from_surfaces(surfaces: Iterable[ContractSurface]) -> tuple[MinedInvariant, ...]:
    out: list[MinedInvariant] = []
    for surface in surfaces:
        out.extend(mine_invariants(surface))
    return tuple(out)


__all__ = ["MinedInvariant", "mine_invariants", "mine_from_surfaces"]
