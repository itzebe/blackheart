"""One typed IR for every front end, and one place that decides aliasing.

Every engine in BLACKHEART used to grow its own little model of a program: the
synthesiser its statements, the symbolic executor its expressions, the value
engine its ledgers. That is how a construct ends up modelled in one place and
invisible in another. This package is the single representation they share: a
function is a graph of basic blocks, a block is a list of typed instructions with
resolved operand expressions, and an instruction carries the effects it has --
reads, writes, calls, guards -- in a form that survives leaving the source behind.

The lift from bytecode (:mod:`blackheart.ir.lift`) produces the same shape, so a
closed component and an open one are analysed by the same code. That is the whole
point of a spine: depth added once is depth added everywhere.

:func:`may_alias` is the soundness boundary. It answers three-valued: ``True``
when two references certainly name the same cell, ``False`` when they certainly
do not, and ``None`` when the tool cannot prove it. A caller that treats ``None``
as ``False`` has reintroduced the false negative the IR exists to remove.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

#: Address spaces a reference can live in. They never alias across spaces.
SPACES = ("storage", "transient", "memory", "calldata", "code", "stack")


@dataclass(frozen=True)
class Expr:
    """A pure expression over constants, calldata, environment and storage reads."""

    op: str
    args: tuple[Any, ...] = ()

    def __str__(self) -> str:  # compact enough for a report line
        if not self.args:
            return self.op
        return f"{self.op}(" + ", ".join(str(a) for a in self.args) + ")"


def const(value: int) -> Expr:
    return Expr("const", (int(value) & ((1 << 256) - 1),))


def is_const(e: Optional[Expr]) -> bool:
    return isinstance(e, Expr) and e.op == "const" and len(e.args) == 1


def const_value(e: Optional[Expr]) -> Optional[int]:
    if not isinstance(e, Expr) or e.op != "const" or len(e.args) != 1:
        return None
    return int(e.args[0])


@dataclass(frozen=True)
class Ref:
    """A memory cell: a space plus a base and an index path."""

    space: str
    base: str = ""
    index: tuple[Any, ...] = ()

    def __str__(self) -> str:
        path = "".join(f"[{i}]" for i in self.index)
        return f"{self.space}:{self.base}{path}"


@dataclass(frozen=True)
class CallEdge:
    kind: str  # call | staticcall | delegatecall | create | create2
    target: Optional[Expr] = None
    selector: Optional[str] = None
    value: Optional[Expr] = None
    args: tuple[Expr, ...] = ()
    returns: Optional[Ref] = None


@dataclass(frozen=True)
class Effect:
    kind: str  # read | write | call | require | revert | return | log | unknown
    ref: Optional[Ref] = None
    value: Optional[Expr] = None
    call: Optional[CallEdge] = None
    note: str = ""


@dataclass(frozen=True)
class Instruction:
    pc: int
    op: str
    operands: tuple[Expr, ...] = ()
    effects: tuple[Effect, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "pc": self.pc,
            "op": self.op,
            "operands": [str(o) for o in self.operands],
            "effects": [
                {"kind": e.kind, "ref": str(e.ref) if e.ref else "",
                 "value": str(e.value) if e.value else "", "note": e.note}
                for e in self.effects
            ],
        }


@dataclass(frozen=True)
class Edge:
    """A control-flow edge; ``guard`` is the condition that must hold to take it."""

    target: Optional[int]  # None = an unresolved jump target
    guard: Optional[Expr] = None
    kind: str = "jump"  # jump | fallthrough | return | revert | halt


@dataclass
class Block:
    start: int
    instructions: list[Instruction] = field(default_factory=list)
    edges: list[Edge] = field(default_factory=list)
    entry_stack: tuple[Expr, ...] = ()

    @property
    def writes(self) -> list[Effect]:
        return [e for i in self.instructions for e in i.effects if e.kind == "write"]

    @property
    def calls(self) -> list[Effect]:
        return [e for i in self.instructions for e in i.effects if e.kind == "call"]

    @property
    def guards(self) -> list[Effect]:
        return [e for i in self.instructions for e in i.effects if e.kind == "require"]


@dataclass
class Function:
    name: str
    selector: Optional[str]
    entry: int
    blocks: dict[int, Block] = field(default_factory=dict)
    unmodelled: list[str] = field(default_factory=list)

    @property
    def reachable(self) -> bool:
        return bool(self.blocks)

    def effects(self) -> list[Effect]:
        return [e for b in self.blocks.values() for i in b.instructions
                for e in i.effects]


@dataclass
class Program:
    functions: dict[str, Function] = field(default_factory=dict)
    source: str = "bytecode"  # bytecode | source
    digest: str = ""
    dispatch: str = "RECOVERED"  # RECOVERED | UNRECOVERED
    unmodelled: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "digest": self.digest,
            "dispatch": self.dispatch,
            "unmodelled": list(self.unmodelled),
            "notes": list(self.notes),
            "functions": [
                {
                    "name": f.name, "selector": f.selector, "entry": f.entry,
                    "blocks": len(f.blocks),
                    "writes": [str(e.ref) for e in f.effects() if e.kind == "write"],
                    "calls": [str(e.call) for e in f.effects() if e.kind == "call"],
                    "guards": [str(e.value) for e in f.effects() if e.kind == "require"],
                    "unmodelled": list(f.unmodelled),
                }
                for f in self.functions.values()
            ],
        }


def may_alias(a: Ref, b: Ref) -> Optional[bool]:
    """Three-valued alias answer. ``None`` means "cannot prove", never "no"."""
    if a.space != b.space:
        return False
    if a.base != b.base:
        return None
    if len(a.index) != len(b.index):
        return None
    verdict: Optional[bool] = True
    for x, y in zip(a.index, b.index):
        if x == y:
            continue
        vx = const_value(x) if isinstance(x, Expr) else (x if isinstance(x, int) else None)
        vy = const_value(y) if isinstance(y, Expr) else (y if isinstance(y, int) else None)
        if vx is not None and vy is not None:
            return False
        verdict = None
    return verdict
