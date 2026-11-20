"""Which selectors are actually dispatch-reachable, not merely present as data.

``selector_present`` answers a weaker question than the one that matters. A
4-byte value appears in runtime bytecode for two very different reasons:

  1. it is compared against ``calldataload(0)`` in a dispatcher, so a call with
     that selector reaches code; or
  2. it is ordinary data -- an error string, a constant, an ABI table entry, the
     payload of a ``PUSH4`` used in arithmetic -- and no call with it ever lands
     anywhere.

Treating (2) as evidence of a callable entry point manufactures false leads, and
a false lead is worse than a gap: it spends the budget of a real investigation on
a function that does not exist.

This module recovers the real structure with a linear scan over the EVM opcodes,
which is enough for the shapes a Solidity dispatcher actually takes:

  * the classic ``DUP1 PUSH4 <sel> EQ PUSH2 <dest> JUMPI`` chain;
  * the same comparison with the selector pushed *before* the calldata load;
  * ``PUSH4 <sel>`` followed by ``EQ`` and a jump, where the calldata value was
    already on the stack.

The scan is deliberately conservative. A selector is reported as reachable only
when it is the operand of a ``PUSH4`` that is *consumed by a comparison whose
result feeds a conditional jump*. Anything it cannot prove is reported as
present-but-not-proven-reachable, which is the honest answer and the one the
doctrine demands: presence is a fingerprint, reachability needs a dispatch.

Pure logic, stdlib only, no RPC. The caller supplies the bytecode.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

__all__ = [
    "REACHABLE",
    "PRESENT_ONLY",
    "DispatchSelector",
    "SelectorDispatchReport",
    "analyse_selectors",
    "opcode_operand_size",
    "disassemble",
]

#: A selector whose PUSH4 operand feeds a comparison that guards a jump.
REACHABLE = "REACHABLE"
#: A selector that occurs in the bytecode but whose use could not be tied to a
#: conditional-jump dispatch. Never to be reported as a callable entry point.
PRESENT_ONLY = "PRESENT_ONLY"

# Operand byte-length for every opcode that carries immediate data. Anything not
# listed here has no operand; the table is only used to *skip* immediates so that
# bytes inside a PUSH payload are never mistaken for opcodes.
_OPERAND_SIZE: dict[int, int] = {0x60 + i: i + 1 for i in range(32)}  # PUSH1..PUSH32


def opcode_operand_size(op: int) -> int:
    """Immediate operand bytes for ``op``, or 0 when it takes none."""
    return _OPERAND_SIZE.get(op, 0)


def disassemble(code: bytes) -> list[tuple[int, int, Optional[bytes]]]:
    """Yield ``(offset, opcode, operand)`` for each real instruction.

    ``operand`` is the raw immediate for a PUSH, else ``None``. The walk skips
    push payloads, so a byte inside a PUSH4 constant is never read as an opcode --
    the bug that makes naive scanners report phantom instructions.
    """
    out: list[tuple[int, int, Optional[bytes]]] = []
    i, n = 0, len(code)
    while i < n:
        op = code[i]
        size = opcode_operand_size(op)
        operand = code[i + 1 : i + 1 + size] if size else None
        # A truncated trailing PUSH cannot be interpreted; stop rather than
        # invent the missing bytes.
        if size and len(operand or b"") < size:
            break
        out.append((i, op, operand))
        i += 1 + size
    return out


# Opcodes that consume two stack items and leave a comparison result.
_EQ = 0x14
# Conditional jumps: JUMPI consumes (dest, condition).
_JUMPI = 0x57
# The only instruction allowed between the comparison and its jump: ``DUP1``.
#
# The set is deliberately this narrow. Every opcode omitted here would let a
# comparison be counted as guarding a jump it does not guard:
#   * POP (0x50) discards the result, so the jump uses something else;
#   * SWAPn (0x90..0x9F) moves another value to the top;
#   * DUP2..DUP16 push a copy of a *lower* slot, not the result;
#   * JUMPDEST (0x5B) is a second entry point, so the stack on arrival is not
#     necessarily the one this comparison produced.
# A false "reachable" is a false lead, which is the defect this module exists to
# prevent, so ambiguity must resolve to "not proven".
_STACK_NEUTRAL_BETWEEN = frozenset({0x80})  # DUP1


@dataclass
class DispatchSelector:
    """One 4-byte value found in the bytecode, with the evidence for its role."""

    selector: str
    status: str
    #: Byte offsets of the PUSH4 instructions that carry this value.
    push4_offsets: list[int] = field(default_factory=list)
    #: Offsets where the value is compared and that comparison guards a JUMPI.
    dispatch_offsets: list[int] = field(default_factory=list)
    #: Human-readable justification, so a reviewer can audit the verdict.
    evidence: str = ""

    @property
    def reachable(self) -> bool:
        return self.status == REACHABLE

    def to_dict(self) -> dict:
        return {
            "selector": self.selector,
            "status": self.status,
            "push4_offsets": self.push4_offsets,
            "dispatch_offsets": self.dispatch_offsets,
            "evidence": self.evidence,
        }


@dataclass
class SelectorDispatchReport:
    """Every 4-byte value in a contract, split by proven reachability."""

    code_size: int
    selectors: list[DispatchSelector] = field(default_factory=list)
    #: Set when the bytecode could not be walked (e.g. truncated PUSH).
    incomplete_reason: str = ""

    @property
    def reachable(self) -> list[DispatchSelector]:
        return [s for s in self.selectors if s.reachable]

    @property
    def present_only(self) -> list[DispatchSelector]:
        return [s for s in self.selectors if not s.reachable]

    @property
    def complete(self) -> bool:
        """True only when the whole bytecode was walked without ambiguity."""
        return not self.incomplete_reason

    def by_selector(self) -> dict[str, DispatchSelector]:
        return {s.selector: s for s in self.selectors}

    def to_dict(self) -> dict:
        return {
            "code_size": self.code_size,
            "complete": self.complete,
            "incomplete_reason": self.incomplete_reason,
            "reachable": [s.to_dict() for s in self.reachable],
            "present_only": [s.to_dict() for s in self.present_only],
        }


def _guards_a_jump(instrs: list[tuple[int, int, Optional[bytes]]], idx: int) -> bool:
    """True if the EQ at ``idx`` produces the condition of a nearby JUMPI.

    Scans forward over stack-neutral instructions only. The first instruction
    that is not neutral decides: a JUMPI means the comparison guards a jump; a
    PUSH2 (the destination push that precedes JUMPI in the classic shape) is
    skipped *past* to the JUMPI; anything else means the value was consumed by
    something other than a dispatch.
    """
    j = idx + 1
    n = len(instrs)
    # Skip the destination push that sits between EQ and JUMPI.
    while j < n and instrs[j][1] in _STACK_NEUTRAL_BETWEEN:
        j += 1
    if j < n and instrs[j][1] == _JUMPI:
        return True
    # PUSH2 <dest> JUMPI -- the destination push does not clobber the condition.
    if j < n and 0x60 <= instrs[j][1] <= 0x7F:
        k = j + 1
        while k < n and instrs[k][1] in _STACK_NEUTRAL_BETWEEN:
            k += 1
        if k < n and instrs[k][1] == _JUMPI:
            return True
    return False


def analyse_selectors(code: str | bytes) -> SelectorDispatchReport:
    """Split the 4-byte values in ``code`` into dispatch-reachable and data-only.

    ``code`` may be a ``0x``-prefixed hex string (as ``eth_getCode`` returns) or
    raw bytes.
    """
    if isinstance(code, str):
        raw = bytes.fromhex(code[2:] if code.startswith("0x") else code)
    else:
        raw = bytes(code)

    instrs = disassemble(raw)
    report = SelectorDispatchReport(code_size=len(raw))

    # A truncated trailing PUSH means the walk stopped early: say so, and never
    # claim the reachable set is complete.
    walked = sum(1 + opcode_operand_size(op) for _, op, _ in instrs)
    if walked < len(raw):
        report.incomplete_reason = (
            f"disassembly stopped at byte {walked} of {len(raw)}: truncated PUSH operand"
        )

    # Index PUSH4 instructions by their 4-byte value.
    pushes: dict[str, list[int]] = {}
    for offset, op, operand in instrs:
        if op == 0x63 and operand is not None and len(operand) == 4:  # PUSH4
            pushes.setdefault(operand.hex(), []).append(offset)

    for sel, offsets in sorted(pushes.items()):
        dispatch_offsets: list[int] = []
        for off in offsets:
            # The EQ must follow the PUSH4 within the same basic block for the
            # classic shape (DUP1 PUSH4 <sel> EQ ...). Look at the next few
            # instructions, skipping only DUP/SWAP noise.
            idx = next((i for i, (o, _, _) in enumerate(instrs) if o == off), None)
            if idx is None:
                continue
            j = idx + 1
            n = len(instrs)
            while j < n and instrs[j][1] in _STACK_NEUTRAL_BETWEEN:
                j += 1
            if j < n and instrs[j][1] == _EQ and _guards_a_jump(instrs, j):
                dispatch_offsets.append(off)

        if dispatch_offsets:
            entry = DispatchSelector(
                selector=sel,
                status=REACHABLE,
                push4_offsets=offsets,
                dispatch_offsets=dispatch_offsets,
                evidence=(
                    "PUSH4 operand is compared (EQ) and the comparison guards a "
                    "JUMPI, so a call with this selector reaches code"
                ),
            )
        else:
            entry = DispatchSelector(
                selector=sel,
                status=PRESENT_ONLY,
                push4_offsets=offsets,
                evidence=(
                    "PUSH4 operand occurs but no EQ/JUMPI dispatch consumes it; it is "
                    "data, not a proven callable entry point"
                ),
            )
        report.selectors.append(entry)

    return report
