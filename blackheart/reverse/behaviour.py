"""Per-function behaviour, recovered from the CFG.

This is the part that answers "where might this code go wrong" for a component
with no source. For each dispatch entry the summary records what the function
does with the three things that decide whether a stranger can take something:

  * **storage** -- which constant slots it reads and writes (a write to a slot an
    owner check does not dominate is a takeover candidate);
  * **calls** -- ``CALL`` / ``CALLCODE`` / ``DELEGATECALL`` / ``STATICCALL``,
    whether value is attached, and whether the target or the calldata is read
    from calldata (the controlled-target shape);
  * **authority** -- whether ``CALLER`` is compared and the comparison guards a
    jump (a caller check), and whether ``SELFDESTRUCT`` is reachable.

Everything here is a summary of *what the bytecode does*, not of what the author
meant. A body recovered this way is ``UNMODELLED``: the interpreter cannot say
what the values mean, and the report must not pretend otherwise.

Honest limits, stated once and carried on every summary:

  * a slot is recorded only when it is a constant pushed in the same block;
    a computed slot is ``dynamic``;
  * a caller check is recognised only in the ``CALLER ... EQ/SUB ... JUMPI``
    shape; a check assembled differently reads as *not seen*, which is why a
    finding needs ``caller_seen is False`` and never merely ``caller_checked``;
  * reachability is bounded by the CFG, so a dynamic jump makes a summary
    incomplete rather than clean.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..deployed_selectors import analyse_selectors
from .disasm import BasicBlock, ControlFlowGraph, Instruction, build_cfg

CALL_OPS = {0xF1: "CALL", 0xF2: "CALLCODE", 0xF4: "DELEGATECALL", 0xFA: "STATICCALL"}
_CALLER = 0x33
_CALLVALUE = 0x34
_CALLDATALOAD = 0x35
_SLOAD = 0x54
_SSTORE = 0x55
_SELFDESTRUCT = 0xFF
_EQ = 0x14
_SUB = 0x03
_ISZERO = 0x15
_JUMPI = 0x57
_LOG0 = 0xA0
_LOG4 = 0xA4
_CREATE = 0xF0
_CREATE2 = 0xF5


@dataclass(frozen=True)
class ExternalCall:
    kind: str
    offset: int
    #: True when CALLVALUE appears in the same block (value may be attached).
    value_possible: bool
    #: True when the target or the calldata is read from calldata in the block.
    calldata_fed: bool

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "offset": self.offset,
            "value_possible": self.value_possible,
            "calldata_fed": self.calldata_fed,
        }


@dataclass
class FunctionBehaviour:
    selector: str
    signature: str
    entry: int
    blocks: tuple[int, ...] = ()
    storage_reads: tuple[int | None, ...] = ()
    storage_writes: tuple[int | None, ...] = ()
    calls: tuple[ExternalCall, ...] = ()
    caller_seen: bool = False
    caller_checked: bool = False
    callvalue_seen: bool = False
    selfdestruct: bool = False
    logs: int = 0
    creates: int = 0
    #: Slots that could not be resolved to a constant.
    dynamic_slots: int = 0
    #: True when the traversal left this function and reached another dispatch
    #: entry, so the reachable effects belong to more than one function.
    summary_unknown: bool = False
    #: Reasons the summary is not a complete account of the function.
    incomplete: tuple[str, ...] = ()

    @property
    def body_modelled(self) -> bool:
        return False  # a recovered body is never modelled

    def to_dict(self) -> dict:
        return {
            "selector": self.selector,
            "signature": self.signature,
            "entry": self.entry,
            "blocks": list(self.blocks),
            "storage_reads": list(self.storage_reads),
            "storage_writes": list(self.storage_writes),
            "calls": [c.to_dict() for c in self.calls],
            "caller_seen": self.caller_seen,
            "caller_checked": self.caller_checked,
            "callvalue_seen": self.callvalue_seen,
            "selfdestruct": self.selfdestruct,
            "logs": self.logs,
            "creates": self.creates,
            "dynamic_slots": self.dynamic_slots,
            "summary_unknown": self.summary_unknown,
            "body_modelled": self.body_modelled,
            "incomplete": list(self.incomplete),
        }


def _constant_slot(instructions: list[Instruction], index: int) -> int | None:
    """The constant pushed within the last few instructions, else ``None``.

    ``SSTORE`` consumes ``(slot, value)``; the slot is pushed first, so a
    ``PUSHn <slot> ... SSTORE`` sequence names it. A slot assembled by arithmetic
    is dynamic -- guessing it would attribute a write to the wrong variable.
    """
    for j in range(index - 1, max(index - 6, -1), -1):
        ins = instructions[j]
        if ins.is_push:
            return ins.push_value()
        if ins.op in (_SLOAD, _SSTORE, _CALLER, _CALLDATALOAD):
            return None
    return None


def _caller_checked(block: BasicBlock, index: int) -> bool:
    """``CALLER`` compared and the result guarding a jump, within the block."""
    window = block.instructions[index:index + 8]
    ops = [i.op for i in window]
    if _EQ not in ops and _SUB not in ops:
        return False
    cmp_at = min((ops.index(op) for op in (_EQ, _SUB) if op in ops), default=-1)
    if cmp_at < 0:
        return False
    rest = ops[cmp_at + 1:]
    if _ISZERO in rest:
        rest = rest[rest.index(_ISZERO) + 1:]
    return _JUMPI in rest[:3]


def _summarise_block(block: BasicBlock, behaviour: FunctionBehaviour) -> None:
    instrs = block.instructions
    for index, ins in enumerate(instrs):
        if ins.op == _CALLER:
            behaviour.caller_seen = True
            if _caller_checked(block, index):
                behaviour.caller_checked = True
        elif ins.op == _CALLVALUE:
            behaviour.callvalue_seen = True
        elif ins.op == _SLOAD:
            slot = _constant_slot(instrs, index)
            if slot is None:
                behaviour.dynamic_slots += 1
            else:
                behaviour.storage_reads = behaviour.storage_reads + (slot,)
        elif ins.op == _SSTORE:
            slot = _constant_slot(instrs, index)
            if slot is None:
                # A computed slot is still a write. Dropping it made a mapping
                # the whole state of a contract -- WETH's balances -- read as
                # write-free, so the unguarded-write rule could never fire.
                behaviour.dynamic_slots += 1
            behaviour.storage_writes = behaviour.storage_writes + (slot,)
        elif ins.op in CALL_OPS:
            fed = any(i.op == _CALLDATALOAD for i in instrs)
            behaviour.calls = behaviour.calls + (ExternalCall(
                kind=CALL_OPS[ins.op], offset=ins.offset,
                value_possible=any(i.op == _CALLVALUE for i in instrs),
                calldata_fed=fed,
            ),)
        elif ins.op == _SELFDESTRUCT:
            behaviour.selfdestruct = True
        elif _LOG0 <= ins.op <= _LOG4:
            behaviour.logs += 1
        elif ins.op in (_CREATE, _CREATE2):
            behaviour.creates += 1


def summarise(
    code: str | bytes,
    *,
    cfg: ControlFlowGraph | None = None,
    resolve=None,
) -> tuple[FunctionBehaviour, ...]:
    """Summarise every dispatch-reachable function in ``code``.

    ``resolve`` maps a selector to a signature; the default uses the built-in
    table. A function whose entry block is not in the CFG is still summarised as
    an entry with an ``incomplete`` reason rather than dropped.
    """
    from .abi import resolve_signature

    resolve = resolve or resolve_signature
    cfg = cfg or build_cfg(code)
    report = analyse_selectors(code)

    def _entry_start(entry) -> int:
        # The dispatch comparison sits inside the dispatcher block; the function
        # begins at the jump *destination*, which is the next JUMPDEST after it.
        compare = entry.dispatch_offsets[0] if entry.dispatch_offsets else -1
        block = cfg.block_containing(compare) if compare >= 0 else None
        start = entry.destinations[0] if entry.destinations else -1
        if start < 0 and block is not None:
            # No recorded destination: fall back to the block's jump edge (the
            # *larger* successor), never the fall-through revert stub.
            jumps = [s for s in block.successors if s > block.start]
            start = max(jumps) if jumps else -1
        return start

    resolved = [(entry, _entry_start(entry)) for entry in report.reachable]
    entry_starts = {start for _, start in resolved if start >= 0}
    out: list[FunctionBehaviour] = []
    for entry, entry_start in resolved:
        behaviour = FunctionBehaviour(
            selector=entry.selector,
            signature=resolve(entry.selector).signature,
            entry=entry_start,
        )
        starts = cfg.reachable_from(behaviour.entry) if behaviour.entry >= 0 else set()
        if not starts:
            behaviour.incomplete = behaviour.incomplete + (
                "entry block not present in the recovered CFG",)
            out.append(behaviour)
            continue
        behaviour.blocks = tuple(sorted(starts))
        others = (entry_starts - {behaviour.entry}) & starts
        if others:
            # The traversal followed a constant jump into code another selector
            # also enters. Without a stack model the two bodies cannot be told
            # apart, so the reachable effects belong to more than one function
            # and must not be reported as this one's: attributing them invented
            # a write and a call on every function of a 47-selector dispatcher.
            behaviour.summary_unknown = True
            behaviour.incomplete = behaviour.incomplete + (
                f"reaches {len(others)} other function "
                f"{'entry' if len(others) == 1 else 'entries'}; the summary "
                "cannot be attributed to this function",)
        for start in sorted(starts):
            block = cfg.block_at(start)
            if block is None:
                continue
            if block.dynamic:
                reason = ("jump table at " + hex(block.start) if block.table_like
                          else "unresolved jump at " + hex(block.start))
                behaviour.incomplete = behaviour.incomplete + (reason,)
            if block.invalid_target:
                behaviour.incomplete = behaviour.incomplete + (
                    "constant jump target is not a block start at " + hex(block.start),)
            _summarise_block(block, behaviour)
        # Deduplicate while preserving order, so the report reads like the code.
        behaviour.storage_reads = tuple(dict.fromkeys(behaviour.storage_reads))
        behaviour.storage_writes = tuple(dict.fromkeys(behaviour.storage_writes))
        out.append(behaviour)
    return tuple(out)
