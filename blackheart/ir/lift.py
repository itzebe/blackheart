"""Lift runtime bytecode into the shared IR.

The lift is deliberately conservative. It recovers the dispatch table, walks the
control-flow graph with a symbolic stack, and records the effects it can prove:
storage writes with a symbolic slot, reads, external calls, the guard a branch
implies, and the terminal (return/revert/halt). Anything it cannot resolve -- a
dynamic jump, a stack height that disagrees at a merge, an opcode outside the
subset -- marks the *function* unmodelled and names the reason. A lifted function
is therefore either analysed or explicitly refused, never quietly half-modelled.

This is not a decompiler that pretends to recover source. It recovers behaviour,
which is what a certifier can use, and :mod:`blackheart.ir.differential` proves
the recovered behaviour against the deployed code before any finding may cite it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from . import CallEdge, Effect, Edge, Expr, Function, Instruction, Program, Ref, const
from .interp import _BINARY, decode

MASK = (1 << 256) - 1

_MAX_BLOCKS = 96
_MAX_PATHS = 512
_MAX_STEPS = 40_000


def recover_dispatch(code: bytes) -> dict[str, int]:
    """Recover ``selector -> entry pc`` from the classic dispatcher shape.

    The pattern is ``PUSH4 <selector>`` within a few instructions of ``PUSH2
    <dest> JUMPI``. It covers solc's dispatcher across compiler versions; a
    program that does not match is reported as ``UNRECOVERED`` rather than guessed.
    """
    ops, _ = decode(code)
    pcs = sorted(ops)
    found: dict[str, int] = {}
    for i, pc in enumerate(pcs):
        name, imm, _size = ops[pc]
        if name != "PUSH4":
            continue
        window = pcs[i + 1: i + 8]
        dest: Optional[int] = None
        saw_jumpi = False
        for w in window:
            wname, wimm, _ = ops[w]
            if wname == "PUSH2" and dest is None:
                dest = wimm
            if wname == "JUMPI":
                saw_jumpi = True
                break
            if wname == "PUSH4":
                break
        if dest is not None and saw_jumpi:
            found[f"{imm:08x}"] = dest
    return found


@dataclass
class _Frame:
    pc: int
    stack: tuple[Expr, ...]
    selector: str
    depth: int


@dataclass
class _Lift:
    code: bytes
    ops: dict[int, tuple[str, int, int]]
    jumpdests: set[int]
    program: Program
    entry_to_selector: dict[int, str] = field(default_factory=dict)
    visited: dict[str, dict[int, int]] = field(default_factory=dict)  # fn -> pc -> height
    paths: int = 0

    def function(self, selector: str, entry: int) -> Function:
        fn = self.program.functions.get(selector)
        if fn is None:
            fn = Function(name=f"selector_{selector}" if selector != "fallback" else "fallback",
                          selector=None if selector == "fallback" else selector,
                          entry=entry)
            self.program.functions[selector] = fn
            self.visited[selector] = {}
        return fn

    def walk(self) -> None:
        start = _Frame(pc=0, stack=(), selector="fallback", depth=0)
        work: list[_Frame] = [start]
        while work and self.paths < _MAX_PATHS:
            frame = work.pop()
            self.paths += 1
            selector = self.entry_to_selector.get(frame.pc, frame.selector)
            frame.selector = selector
            fn = self.function(selector, frame.pc)
            for successor, selector, stack in self._block(fn, frame):
                work.append(_Frame(pc=successor, stack=stack,
                                   selector=selector, depth=frame.depth + 1))

    def _block(self, fn: Function, frame: _Frame):
        if len(fn.blocks) >= _MAX_BLOCKS:
            fn.unmodelled.append("block budget exhausted")
            return []
        heights = self.visited.setdefault(fn.selector or "fallback", {})
        if frame.pc in heights:
            if heights[frame.pc] != len(frame.stack):
                fn.unmodelled.append(
                    f"stack height disagrees at pc {frame.pc}: "
                    f"{heights[frame.pc]} vs {len(frame.stack)}")
            return []
        heights[frame.pc] = len(frame.stack)

        stack = list(frame.stack)
        builder = _BlockBuilder(self, fn, frame.pc, tuple(frame.stack))
        pc = frame.pc
        steps = 0
        while steps < _MAX_STEPS:
            steps += 1
            if pc not in self.ops:
                fn.unmodelled.append(f"pc {pc} outside code")
                builder.close("halt")
                break
            name, imm, size = self.ops[pc]
            if name == "JUMPDEST":
                builder.mark(pc)
                pc += 1
                continue
            next_pc, terminal = builder.step(pc, name, imm, stack)
            if terminal:
                break
            pc = next_pc
        else:
            fn.unmodelled.append("step budget exhausted")
            builder.close("halt")
        return [(edge.target, frame.selector, tuple(builder.stack))
                for edge in builder.block.edges if edge.target is not None]


class _BlockBuilder:
    """Accumulates one basic block and returns its successors."""

    def __init__(self, lift: _Lift, fn: Function, start: int,
                 entry_stack: tuple[Expr, ...]) -> None:
        from . import Block

        self.lift = lift
        self.fn = fn
        self.start = start
        self.stack = list(entry_stack)
        self.block = Block(start=start, entry_stack=entry_stack)
        self.memory: dict[int, Expr] = {}

    # -- stack helpers --------------------------------------------------- #
    def pop(self) -> Expr:
        if not self.stack:
            return Expr("stack_underflow")
        return self.stack.pop()

    def push(self, value: Expr) -> None:
        self.stack.append(value)

    def mark(self, pc: int) -> None:
        if not self.block.instructions:
            self.block.start = pc
            self.block.entry_stack = tuple(self.stack)

    def record(self, pc: int, op: str, operands: tuple[Expr, ...],
               effects: tuple[Effect, ...] = ()) -> None:
        self.block.instructions.append(
            Instruction(pc=pc, op=op, operands=operands, effects=effects))

    def close(self, kind: str, target: Optional[int] = None,
              guard: Optional[Expr] = None) -> None:
        self.block.edges.append(Edge(target=target, guard=guard, kind=kind))
        self._store()

    def fork(self, dest: int, fallthrough: int, cond: Expr) -> None:
        self.block.edges.append(Edge(target=dest, guard=cond, kind="jump"))
        self.block.edges.append(
            Edge(target=fallthrough, guard=Expr("iszero", (cond,)), kind="fallthrough"))
        self._store()

    def _store(self) -> None:
        if self.block.instructions or self.block.edges:
            self.fn.blocks[self.block.start] = self.block

    # -- one instruction -------------------------------------------------- #
    def step(self, pc: int, name: str, imm: int,
             stack: list[Expr]) -> tuple[int, bool]:
        next_pc = pc + 1 + self.lift.ops[pc][2]
        if name.startswith("PUSH"):
            self.push(const(imm))
        elif name.startswith("DUP"):
            depth = int(name[3:])
            self.push(self.stack[-depth] if len(self.stack) >= depth
                      else Expr("stack_underflow"))
        elif name.startswith("SWAP"):
            depth = int(name[4:]) + 1
            if len(self.stack) >= depth:
                self.stack[-1], self.stack[-depth] = self.stack[-depth], self.stack[-1]
            else:
                self.fn.unmodelled.append(f"swap past the stack at pc {pc}")
        elif name.startswith("LOG"):
            count = int(name[3:]) + 2
            operands = tuple(self.pop() for _ in range(count))
            self.record(pc, name, operands, (Effect("log", note=name),))
        elif name in _BINARY:
            a, b = self.pop(), self.pop()
            self.push(_fold(name.lower(), (a, b)))
            self.record(pc, name, (a, b))
        elif name == "ISZERO":
            a = self.pop()
            self.record(pc, name, (a,))
            self.push(_fold("iszero", (a,)))
        elif name == "NOT":
            a = self.pop()
            self.push(Expr("not", (a,)) if a.args or a.op != "const"
                      else const(~int(a.args[0])))
        elif name == "POP":
            self.record(pc, name, (self.pop(),))
        elif name == "CALLDATALOAD":
            off = self.pop()
            self.record(pc, name, (off,))
            self.push(Expr("calldata", (off,)))
        elif name == "CALLDATASIZE":
            self.push(Expr("calldatasize"))
        elif name in ("CALLER", "ORIGIN", "CALLVALUE", "ADDRESS", "SELFBALANCE"):
            self.push(Expr(name.lower()))
        elif name in ("TIMESTAMP", "NUMBER", "CHAINID", "GASLIMIT", "BASEFEE",
                      "COINBASE", "PREVRANDAO", "GASPRICE", "MSIZE", "PC", "GAS",
                      "CODESIZE", "RETURNDATASIZE"):
            self.push(Expr(name.lower()))
        elif name == "MLOAD":
            off = self.pop()
            key = _const(off)
            value = self.memory.get(key) if key is not None else None
            self.push(value or Expr("mload", (off,)))
        elif name == "MSTORE":
            off, value = self.pop(), self.pop()
            key = _const(off)
            if key is None:
                self.fn.unmodelled.append(f"symbolic mstore offset at pc {pc}")
            else:
                self.memory[key] = value
        elif name in ("MSTORE8", "MCOPY", "CALLDATACOPY", "CODECOPY", "RETURNDATACOPY"):
            _ = [self.pop() for _ in range(3)]
            self.fn.unmodelled.append(f"{name} not modelled at pc {pc}")
        elif name == "KECCAK256":
            off, size = self.pop(), self.pop()
            self.push(_fold("keccak", (off, size)))
        elif name == "SLOAD":
            slot = self.pop()
            self.record(pc, name, (slot,),
                        (Effect("read", ref=Ref("storage", "slot", (slot,))),))
            self.push(Expr("sload", (slot,)))
        elif name == "SSTORE":
            slot, value = self.pop(), self.pop()
            self.record(pc, name, (slot, value),
                        (Effect("write", ref=Ref("storage", "slot", (slot,)),
                                value=value),))
        elif name == "TLOAD":
            slot = self.pop()
            self.push(Expr("tload", (slot,)))
        elif name == "TSTORE":
            slot, value = self.pop(), self.pop()
            self.record(pc, name, (slot, value),
                        (Effect("write", ref=Ref("transient", "slot", (slot,)),
                                value=value),))
        elif name == "JUMP":
            dest = self.pop()
            target = _const(dest)
            if target is None:
                self.fn.unmodelled.append(f"dynamic jump at pc {pc}")
                self.close("jump", None)
            else:
                self.close("jump", target)
            return next_pc, True
        elif name == "JUMPI":
            dest, cond = self.pop(), self.pop()
            target = _const(dest)
            self.record(pc, name, (cond, dest))
            if target is None:
                self.fn.unmodelled.append(f"dynamic conditional jump at pc {pc}")
                self.close("jump", None, cond)
            else:
                self.fork(target, next_pc, cond)
            return next_pc, True
        elif name == "STOP":
            self.close("halt")
            return next_pc, True
        elif name in ("RETURN", "REVERT"):
            off, size = self.pop(), self.pop()
            self.record(pc, name, (off, size),
                        (Effect("return" if name == "RETURN" else "revert",
                                value=Expr(name.lower(), (off, size))),))
            self.close(name.lower())
            return next_pc, True
        elif name == "INVALID":
            self.close("revert")
            return next_pc, True
        elif name in ("CALL", "CALLCODE"):
            gas, to, call_value, in_off, in_size, out_off, out_size = (
                self.pop() for _ in range(7))
            self.record(pc, name, (to, call_value),
                        (Effect("call", call=CallEdge(
                            kind="call", target=to, value=call_value,
                            args=(in_off, in_size, out_off, out_size))),))
            self.push(Expr("callresult"))
        elif name in ("DELEGATECALL", "STATICCALL"):
            gas, to, in_off, in_size, out_off, out_size = (
                self.pop() for _ in range(6))
            self.record(pc, name, (to,),
                        (Effect("call", call=CallEdge(
                            kind=name.lower(), target=to,
                            args=(in_off, in_size, out_off, out_size))),))
            self.push(Expr("callresult"))
        elif name in ("CREATE", "CREATE2"):
            count = 3 if name == "CREATE" else 4
            _ = [self.pop() for _ in range(count)]
            self.fn.unmodelled.append(f"{name} not modelled at pc {pc}")
            self.push(Expr("create_result"))
        elif name == "SELFDESTRUCT":
            self.pop()
            self.close("halt")
            return next_pc, True
        else:
            self.fn.unmodelled.append(f"{name} not modelled at pc {pc}")
        return next_pc, False


def _const(e: Expr) -> Optional[int]:
    return int(e.args[0]) if e.op == "const" and len(e.args) == 1 else None


def _fold(op: str, args: tuple[Expr, ...]) -> Expr:
    values = [_const(a) for a in args]
    if all(v is not None for v in values):
        ints = [int(v) for v in values if v is not None]
        try:
            if op in _BINARY:
                return const(_BINARY[op.upper()](*ints))
            if op == "iszero":
                return const(int(ints[0] == 0))
            if op == "not":
                return const(MASK ^ ints[0])
            if op == "keccak":
                from ..deployed import keccak256

                offset, size = ints
                return Expr("keccak_dynamic") if size else const(
                    int.from_bytes(keccak256(b""), "big"))
        except (ZeroDivisionError, OverflowError):
            return const(0)
    return Expr(op, args)


def lift(code: bytes) -> Program:
    """Lift runtime bytecode into a :class:`Program`. Never raises on bad code."""
    ops, jumpdests = decode(code)
    from ..deployed import keccak256

    program = Program(source="bytecode", digest=keccak256(code).hex())
    dispatch = recover_dispatch(code)
    if not dispatch:
        program.dispatch = "UNRECOVERED"
        program.notes.append(
            "no selector dispatcher recovered; analysing the runtime entry as `fallback`")
    lift_state = _Lift(
        code=code, ops=ops, jumpdests=jumpdests, program=program,
        entry_to_selector={pc: sel for sel, pc in dispatch.items()},
    )
    lift_state.walk()
    for sel, entry in dispatch.items():
        fn = program.functions.get(sel)
        if fn is None:
            program.functions[sel] = Function(
                name=f"fn_{sel}", selector=sel, entry=entry,
                unmodelled=["entry block never reached"])
        else:
            fn.name = f"fn_{sel}"
    if dispatch:
        program.notes.append(f"dispatcher recovered ({len(dispatch)} selectors)")
    _infer_guards(program)
    for fn in program.functions.values():
        if not fn.reachable:
            fn.unmodelled.append("no reachable block")
    return program


def _infer_guards(program: Program) -> None:
    """A branch whose other side reverts immediately is a guard on the survivor."""
    for fn in program.functions.values():
        for block in list(fn.blocks.values()):
            if len(block.edges) != 2:
                continue
            revert_edges = [e for e in block.edges
                            if e.target is not None
                            and _reverts_only(fn.blocks.get(e.target))]
            if len(revert_edges) != 1:
                continue
            survivor_edge = [e for e in block.edges if e is not revert_edges[0]][0]
            survivor = (fn.blocks.get(survivor_edge.target)
                        if survivor_edge.target is not None else None)
            if survivor is None or survivor_edge.guard is None:
                continue
            if survivor.instructions and survivor.instructions[0].op == "REQUIRE":
                continue
            survivor.instructions.insert(
                0, Instruction(pc=survivor.start, op="REQUIRE",
                               operands=(survivor_edge.guard,),
                               effects=(Effect("require", value=survivor_edge.guard),)))


def _reverts_only(block) -> bool:
    if block is None or block.writes or block.calls:
        return False
    if not any(e.kind in ("revert", "halt") for e in block.edges):
        return False
    return all(
        i.op in ("REVERT", "INVALID", "POP") or i.op.startswith(("PUSH", "DUP", "SWAP"))
        for i in block.instructions
    )
