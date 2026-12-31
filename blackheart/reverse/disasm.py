"""Instructions, basic blocks and the control-flow graph.

The disassembler is :func:`blackheart.deployed_selectors.disassemble`, which
already skips PUSH payloads and strips solc's CBOR trailer; duplicating it here
would let the two disagree about where an instruction starts, and a disagreement
about that is how a phantom instruction becomes a false lead.

What this module adds is the *structure* on top of the instruction stream:
leaders, blocks, resolved jump targets, jump-table recognition, and a
reachability that distinguishes "no path" from "a path through a target I could
not resolve". The second is never reported as unreachable -- it is reported as
unknown, because a dynamic jump hides code and calling it dead would be a lie.

Honest limit: targets are resolved only when the destination is a constant
pushed within the same block (optionally through DUP/SWAP noise). A computed
destination -- a jump table, or a target built from calldata -- sets
``dynamic`` and makes the graph incomplete.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..deployed_selectors import _decode_code, _strip_metadata, disassemble

#: Mnemonics for the opcodes a summary reads, plus the general table below. Only
#: names used in evidence strings are guaranteed; an unknown byte is ``OP_<hex>``.
_NAMES: dict[int, str] = {
    0x00: "STOP", 0x01: "ADD", 0x02: "MUL", 0x03: "SUB", 0x04: "DIV",
    0x05: "SDIV", 0x06: "MOD", 0x07: "SMOD", 0x08: "ADDMOD", 0x09: "MULMOD",
    0x0A: "EXP", 0x0B: "SIGNEXTEND", 0x10: "LT", 0x11: "GT", 0x12: "SLT",
    0x13: "SGT", 0x14: "EQ", 0x15: "ISZERO", 0x16: "AND", 0x17: "OR",
    0x18: "XOR", 0x19: "NOT", 0x1A: "BYTE", 0x1B: "SHL", 0x1C: "SHR",
    0x1D: "SAR", 0x20: "SHA3", 0x30: "ADDRESS", 0x31: "BALANCE",
    0x32: "ORIGIN", 0x33: "CALLER", 0x34: "CALLVALUE", 0x35: "CALLDATALOAD",
    0x36: "CALLDATASIZE", 0x37: "CALLDATACOPY", 0x38: "CODESIZE",
    0x39: "CODECOPY", 0x3A: "GASPRICE", 0x3B: "EXTCODESIZE",
    0x3C: "EXTCODECOPY", 0x3D: "RETURNDATASIZE", 0x3E: "RETURNDATACOPY",
    0x3F: "EXTCODEHASH", 0x40: "BLOCKHASH", 0x41: "COINBASE", 0x42: "TIMESTAMP",
    0x43: "NUMBER", 0x44: "PREVRANDAO", 0x45: "GASLIMIT", 0x46: "CHAINID",
    0x47: "SELFBALANCE", 0x48: "BASEFEE", 0x50: "POP", 0x51: "MLOAD",
    0x52: "MSTORE", 0x53: "MSTORE8", 0x54: "SLOAD", 0x55: "SSTORE",
    0x56: "JUMP", 0x57: "JUMPI", 0x58: "PC", 0x59: "MSIZE", 0x5A: "GAS",
    0x5B: "JUMPDEST", 0x5C: "TLOAD", 0x5D: "TSTORE", 0x5E: "MCOPY",
    0x5F: "PUSH0", 0xA0: "LOG0", 0xA1: "LOG1", 0xA2: "LOG2", 0xA3: "LOG3",
    0xA4: "LOG4", 0xF0: "CREATE", 0xF1: "CALL", 0xF2: "CALLCODE",
    0xF3: "RETURN", 0xF4: "DELEGATECALL", 0xF5: "CREATE2", 0xFA: "STATICCALL",
    0xFD: "REVERT", 0xFE: "INVALID", 0xFF: "SELFDESTRUCT",
}

TERMINATORS = frozenset({0x00, 0xF3, 0xFD, 0xFE, 0xFF})  # STOP RETURN REVERT INVALID SELFDESTRUCT
JUMPS = frozenset({0x56, 0x57})


def mnemonic(op: int) -> str:
    if 0x60 <= op <= 0x7F:
        return f"PUSH{op - 0x5F}"
    if 0x80 <= op <= 0x8F:
        return f"DUP{op - 0x7F}"
    if 0x90 <= op <= 0x9F:
        return f"SWAP{op - 0x8F}"
    return _NAMES.get(op, f"OP_{op:02x}")


@dataclass(frozen=True)
class Instruction:
    offset: int
    op: int
    operand: bytes | None = None

    @property
    def name(self) -> str:
        return mnemonic(self.op)

    @property
    def size(self) -> int:
        return 1 + (len(self.operand) if self.operand else 0)

    @property
    def is_push(self) -> bool:
        return 0x60 <= self.op <= 0x7F or self.op == 0x5F

    def push_value(self) -> int | None:
        """The immediate for PUSH1..PUSH32 (0 for PUSH0), else ``None``."""
        if self.op == 0x5F:
            return 0
        if self.operand is None:
            return None
        return int.from_bytes(self.operand, "big")

    def evidence(self) -> str:
        if self.operand:
            return f"{self.offset:#06x} {self.name} 0x{self.operand.hex()}"
        return f"{self.offset:#06x} {self.name}"


@dataclass
class BasicBlock:
    start: int
    instructions: list[Instruction] = field(default_factory=list)
    successors: tuple[int, ...] = ()
    #: A JUMP/JUMPI whose destination was not a constant in this block.
    dynamic: bool = False
    #: True when the dynamic jump is preceded by a range check (GT/LT), which is
    #: the shape of a jump table rather than an arbitrary computed target.
    table_like: bool = False
    #: A constant destination that is not a block start. The EVM would revert on
    #: such a jump, so this is a mis-parse or invalid code -- never a clean edge.
    invalid_target: bool = False
    #: A jump whose target came from the stack: a function *return*, resolved to
    #: the continuation after every internal call site.
    return_jump: bool = False
    #: A constant JUMP into a JUMPDEST: an internal call, with its continuation.
    call_target: int | None = None
    return_site: int | None = None

    @property
    def end(self) -> int:
        return self.instructions[-1].offset if self.instructions else self.start

    @property
    def terminated(self) -> bool:
        return bool(self.instructions) and (
            self.instructions[-1].op in TERMINATORS
            or self.instructions[-1].op in JUMPS
        )

    def to_dict(self) -> dict:
        return {
            "start": self.start,
            "end": self.end,
            "instructions": [i.evidence() for i in self.instructions],
            "successors": list(self.successors),
            "dynamic": self.dynamic,
            "table_like": self.table_like,
            "invalid_target": self.invalid_target,
            "return_jump": self.return_jump,
            "call_target": self.call_target,
            "return_site": self.return_site,
        }


@dataclass
class ControlFlowGraph:
    code_size: int
    blocks: list[BasicBlock] = field(default_factory=list)
    #: Offsets reachable from block 0 over resolved edges only.
    reachable: frozenset[int] = frozenset()
    #: True when a dynamic jump could hide code; reachability is then a lower bound.
    has_dynamic_jumps: bool = False
    #: Blocks whose constant destination is not a block start (invalid or mis-parsed).
    invalid_targets: tuple[int, ...] = ()
    #: Dynamic jumps resolved as function returns (an over-approximation).
    return_jumps: int = 0
    jump_tables: tuple[int, ...] = ()
    metadata_stripped: bool = False
    #: A truncated trailing PUSH stops the walk; the graph is then partial.
    incomplete_reason: str = ""

    @property
    def complete(self) -> bool:
        return not self.incomplete_reason and not self.has_dynamic_jumps

    def block_at(self, offset: int) -> BasicBlock | None:
        return next((b for b in self.blocks if b.start == offset), None)

    def block_containing(self, offset: int) -> BasicBlock | None:
        """The block whose byte range holds ``offset`` (a dispatch compare, say)."""
        return next((b for b in self.blocks if b.start <= offset <= b.end), None)

    def blocks_in(self, starts: set[int]) -> list[BasicBlock]:
        return [b for b in self.blocks if b.start in starts]

    def reachable_from(self, entry: int) -> set[int]:
        """Block starts reachable from ``entry``, with internal calls and returns.

        A function's own body is not the only code it reaches: a call into an
        internal helper runs the helper's blocks, and the helper's ``return``
        lands at *this* function's continuation. Following every return site in
        the contract instead would let each function inherit every other
        function's writes, which is how a summary invents a caller check. So the
        traversal carries the return sites of the calls it has actually made.
        """
        seen: set[int] = set()
        returns: set[int] = set()
        frontier = [entry]
        while frontier:
            start = frontier.pop()
            if start in seen:
                continue
            block = self.block_at(start)
            if block is None:
                continue
            seen.add(start)
            if block.return_jump:
                frontier.extend(r for r in returns if r not in seen)
                continue
            if block.call_target is not None:
                if block.return_site is not None:
                    returns.add(block.return_site)
                if block.call_target not in seen:
                    frontier.append(block.call_target)
                continue
            frontier.extend(s for s in block.successors if s not in seen)
        return seen

    def to_dict(self) -> dict:
        return {
            "code_size": self.code_size,
            "complete": self.complete,
            "has_dynamic_jumps": self.has_dynamic_jumps,
            "invalid_targets": list(self.invalid_targets),
            "return_jumps": self.return_jumps,
            "jump_tables": list(self.jump_tables),
            "metadata_stripped": self.metadata_stripped,
            "incomplete_reason": self.incomplete_reason,
            "reachable_blocks": sorted(self.reachable),
            "blocks": [b.to_dict() for b in self.blocks],
        }


#: Instructions that may sit between a pushed constant and the JUMP it feeds.
#: Only ``DUP1`` qualifies: it duplicates the top, so the pushed value is still
#: on top when the JUMP executes. A ``SWAP`` or a ``DUP2+`` *reorders* the stack,
#: so the nearest PUSH is no longer the destination -- treating them as
#: transparent made an unrelated address literal look like a jump target, which
#: is how 198 "not a block start" notes appeared on a real 39 KB contract whose
#: every such block was really a ``return`` from the stack.
_TRANSPARENT = frozenset({0x80})


def _constant_before(instructions: list[Instruction], index: int) -> int | None:
    """The value pushed by the last PUSH before ``index``, through DUP1 only.

    A JUMPI consumes ``(dest, condition)``; the destination is pushed first. Only
    a constant destination is a resolved edge -- anything else is dynamic.
    """
    for j in range(index - 1, max(index - 8, -1), -1):
        ins = instructions[j]
        if ins.is_push:
            return ins.push_value()
        if ins.op not in _TRANSPARENT:
            return None
    return None


def _leaders(instrs: list[Instruction]) -> set[int]:
    """Block starts: offset 0, every JUMPDEST, and the byte after a jump/halt.

    A constant jump target is always a JUMPDEST (the EVM requires it), so it is
    already a leader; adding arbitrary PUSH constants would split blocks at data.
    """
    leaders = {instrs[0].offset} if instrs else set()
    for index, ins in enumerate(instrs):
        if ins.op == 0x5B:  # JUMPDEST
            leaders.add(ins.offset)
        if ins.op in JUMPS or ins.op in TERMINATORS:
            if index + 1 < len(instrs):
                leaders.add(instrs[index + 1].offset)
    return leaders


def build_cfg(code: str | bytes) -> ControlFlowGraph:
    """Build the CFG for runtime bytecode (hex string or bytes)."""
    raw = _decode_code(code)
    body, metadata_stripped = _strip_metadata(raw)
    flat = disassemble(body)
    cfg = ControlFlowGraph(code_size=len(raw), metadata_stripped=metadata_stripped)
    if not flat:
        cfg.incomplete_reason = "empty bytecode"
        return cfg

    walked = sum(1 + (len(op) if op else 0) for _, _, op in flat)
    if walked < len(body):
        cfg.incomplete_reason = (
            f"disassembly stopped at byte {walked} of {len(body)}: truncated PUSH operand")

    instrs = [Instruction(offset=o, op=op, operand=operand) for o, op, operand in flat]
    leaders = _leaders(instrs)
    starts = sorted(leaders)
    blocks: list[BasicBlock] = []
    for index, start in enumerate(starts):
        stop = starts[index + 1] if index + 1 < len(starts) else None
        body_instrs = [i for i in instrs
                       if i.offset >= start and (stop is None or i.offset < stop)]
        blocks.append(BasicBlock(start=start, instructions=body_instrs))

    by_start = {b.start: b for b in blocks}

    tables: list[int] = []
    for block in blocks:
        last = block.instructions[-1]
        if last.op == 0x57:  # JUMPI: fall through and jump
            target = _constant_before(block.instructions, len(block.instructions) - 1)
            succ = []
            if target is not None and target in by_start:
                succ.append(target)
            elif target is None:
                block.dynamic = True
            else:
                block.invalid_target = True
            if block.end + last.size in by_start:
                succ.append(block.end + last.size)
            block.successors = tuple(sorted(set(succ)))
        elif last.op == 0x56:  # JUMP
            target = _constant_before(block.instructions, len(block.instructions) - 1)
            if target is not None and target in by_start:
                # A constant JUMP into a JUMPDEST is an internal call (or a
                # tail call): the callee runs, and control may resume after it.
                block.successors = (target,)
                block.call_target = target
                # A continuation is only a real return site if the EVM could jump
                # to it, i.e. it starts with JUMPDEST. The byte after a JUMP is a
                # leader whether or not it is a JUMPDEST, so accepting it blindly
                # made a *tail call* -- which has no continuation at all -- return
                # into whatever code followed, leaking one function's effects into
                # another's summary.
                nxt = block.end + last.size
                nxt_block = by_start.get(nxt)
                if nxt_block is not None and nxt_block.instructions and \
                        nxt_block.instructions[0].op == 0x5B:
                    block.return_site = nxt
            elif target is not None:
                block.invalid_target = True
            elif any(i.op in (0x10, 0x11) for i in block.instructions):
                # A range check before a computed jump: a jump table.
                block.dynamic = True
                block.table_like = True
                tables.append(block.start)
            else:
                # A computed jump with no range check is solc's `return`: the
                # destination is the caller's continuation, resolved per traversal.
                block.return_jump = True
        elif last.op in TERMINATORS:
            block.successors = ()
        else:
            nxt = block.end + last.size
            if nxt in by_start:
                block.successors = (nxt,)

    cfg.blocks = blocks
    cfg.has_dynamic_jumps = any(b.dynamic for b in blocks)
    cfg.invalid_targets = tuple(b.start for b in blocks if b.invalid_target)
    cfg.return_jumps = sum(1 for b in blocks if b.return_jump)
    cfg.jump_tables = tuple(tables)
    cfg.reachable = frozenset(cfg.reachable_from(blocks[0].start)) if blocks else frozenset()
    return cfg
