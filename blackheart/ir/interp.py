"""The IR's executable semantics: one message, a strict opcode subset.

This is deliberately *not* a second EVM product. It executes the subset the
lifter models, and it raises :class:`Unsupported` on anything else, so a program
it cannot run is reported rather than silently mis-modelled. The point is
conformance: :mod:`blackheart.ir.differential` runs the same code through this
interpreter and through :mod:`blackheart.evmworld`, and a divergence means the
lift (or this evaluator) is wrong -- which is exactly the check a decompiler-based
finding must pass before anyone believes it.

Honest limit: Keccak is imported from :mod:`blackheart.deployed`, the same
primitive ``evmworld`` uses, so the differential does not independently test
hashing. Everything else here is an independent implementation.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from ..deployed import keccak256

MASK = (1 << 256) - 1
SIGN = 1 << 255


class Unsupported(Exception):
    """The interpreter met an opcode it does not model. Never read as success."""

    def __init__(self, op: str, pc: int) -> None:
        super().__init__(f"unsupported opcode {op} at pc {pc}")
        self.op = op
        self.pc = pc


@dataclass
class Outcome:
    reverted: bool
    return_data: bytes
    storage: dict[int, int]
    steps: int
    error: str = ""

    def as_dict(self) -> dict:
        return {
            "reverted": self.reverted,
            "return": "0x" + self.return_data.hex(),
            "storage": {str(k): v for k, v in sorted(self.storage.items()) if v},
            "steps": self.steps,
            "error": self.error,
        }


@dataclass
class State:
    stack: list[int] = field(default_factory=list)
    memory: dict[int, int] = field(default_factory=dict)
    storage: dict[int, int] = field(default_factory=dict)
    returndata: bytes = b""
    pc: int = 0

    def push(self, value: int) -> None:
        self.stack.append(value & MASK)

    def pop(self) -> int:
        if not self.stack:
            raise Unsupported("stack-underflow", self.pc)
        return self.stack.pop()


def _signed(x: int) -> int:
    return x - (1 << 256) if x & SIGN else x


def _unwrap(x: int) -> int:
    return x & MASK


def decode(code: bytes) -> tuple[dict[int, tuple[str, int, int]], set[int]]:
    """Decode to ``pc -> (op, immediate, size)`` and the valid jump destinations."""
    ops: dict[int, tuple[str, int, int]] = {}
    jumpdests: set[int] = set()
    pc = 0
    while pc < len(code):
        opcode = code[pc]
        name, size = _OPCODES.get(opcode, (f"UNKNOWN_{opcode:02x}", 0))
        imm = 0
        if name.startswith("PUSH") and name != "PUSH0":
            width = int(name[4:])
            chunk = code[pc + 1: pc + 1 + width]
            imm = int.from_bytes(chunk.ljust(width, b"\x00"), "big")
            size = width
        if name == "JUMPDEST":
            jumpdests.add(pc)
        ops[pc] = (name, imm, size)
        pc += 1 + size
    return ops, jumpdests


_OPCODES: dict[int, tuple[str, int]] = {
    0x00: ("STOP", 0), 0x01: ("ADD", 0), 0x02: ("MUL", 0), 0x03: ("SUB", 0),
    0x04: ("DIV", 0), 0x05: ("SDIV", 0), 0x06: ("MOD", 0), 0x07: ("SMOD", 0),
    0x08: ("ADDMOD", 0), 0x09: ("MULMOD", 0), 0x0A: ("EXP", 0),
    0x0B: ("SIGNEXTEND", 0),
    0x10: ("LT", 0), 0x11: ("GT", 0), 0x12: ("SLT", 0), 0x13: ("SGT", 0),
    0x14: ("EQ", 0), 0x15: ("ISZERO", 0), 0x16: ("AND", 0), 0x17: ("OR", 0),
    0x18: ("XOR", 0), 0x19: ("NOT", 0), 0x1A: ("BYTE", 0), 0x1B: ("SHL", 0),
    0x1C: ("SHR", 0), 0x1D: ("SAR", 0),
    0x20: ("KECCAK256", 0),
    0x30: ("ADDRESS", 0), 0x32: ("ORIGIN", 0), 0x33: ("CALLER", 0),
    0x34: ("CALLVALUE", 0), 0x35: ("CALLDATALOAD", 0), 0x36: ("CALLDATASIZE", 0),
    0x37: ("CALLDATACOPY", 0), 0x38: ("CODESIZE", 0), 0x39: ("CODECOPY", 0),
    0x3A: ("GASPRICE", 0), 0x3B: ("EXTCODESIZE", 0), 0x3D: ("RETURNDATASIZE", 0),
    0x3E: ("RETURNDATACOPY", 0), 0x3F: ("EXTCODEHASH", 0),
    0x40: ("BLOCKHASH", 0), 0x41: ("COINBASE", 0), 0x42: ("TIMESTAMP", 0),
    0x43: ("NUMBER", 0), 0x44: ("PREVRANDAO", 0), 0x45: ("GASLIMIT", 0),
    0x46: ("CHAINID", 0), 0x47: ("SELFBALANCE", 0), 0x48: ("BASEFEE", 0),
    0x50: ("POP", 0), 0x51: ("MLOAD", 0), 0x52: ("MSTORE", 0), 0x53: ("MSTORE8", 0),
    0x54: ("SLOAD", 0), 0x55: ("SSTORE", 0), 0x56: ("JUMP", 0), 0x57: ("JUMPI", 0),
    0x58: ("PC", 0), 0x59: ("MSIZE", 0), 0x5A: ("GAS", 0), 0x5B: ("JUMPDEST", 0),
    0x5C: ("TLOAD", 0), 0x5D: ("TSTORE", 0), 0x5E: ("MCOPY", 0), 0x5F: ("PUSH0", 0),
    0xF0: ("CREATE", 0), 0xF1: ("CALL", 0), 0xF2: ("CALLCODE", 0),
    0xF3: ("RETURN", 0), 0xF4: ("DELEGATECALL", 0), 0xF5: ("CREATE2", 0),
    0xFA: ("STATICCALL", 0), 0xFD: ("REVERT", 0), 0xFE: ("INVALID", 0),
    0xFF: ("SELFDESTRUCT", 0),
}
for _i in range(1, 33):
    _OPCODES[0x5F + _i] = (f"PUSH{_i}", _i)
for _i in range(1, 17):
    _OPCODES[0x7F + _i] = (f"DUP{_i}", 0)
    _OPCODES[0x8F + _i] = (f"SWAP{_i}", 0)
for _i in range(0, 5):
    _OPCODES[0xA0 + _i] = (f"LOG{_i}", 0)


_BINARY = {
    "ADD": lambda a, b: _unwrap(a + b),
    "MUL": lambda a, b: _unwrap(a * b),
    "SUB": lambda a, b: _unwrap(a - b),
    "DIV": lambda a, b: 0 if b == 0 else a // b,
    "SDIV": lambda a, b: 0 if b == 0 else _wrap_signed(_trunc_div(_signed(a), _signed(b))),
    "MOD": lambda a, b: 0 if b == 0 else a % b,
    "SMOD": lambda a, b: 0 if b == 0 else _wrap_signed(
        -((-x) % abs(_signed(b))) if (x := _signed(a)) < 0 else x % abs(_signed(b))),
    "EXP": lambda a, b: pow(a, b, 1 << 256),
    "LT": lambda a, b: int(a < b),
    "GT": lambda a, b: int(a > b),
    "SLT": lambda a, b: int(_signed(a) < _signed(b)),
    "SGT": lambda a, b: int(_signed(a) > _signed(b)),
    "EQ": lambda a, b: int(a == b),
    "AND": lambda a, b: a & b,
    "OR": lambda a, b: a | b,
    "XOR": lambda a, b: a ^ b,
    "SHL": lambda a, b: 0 if a >= 256 else _unwrap(b << a),
    "SHR": lambda a, b: 0 if a >= 256 else b >> a,
    "SAR": lambda a, b: (_signed(b) >> min(a, 255)) & MASK if a < 256 else (
        MASK if _signed(b) < 0 else 0),
    "BYTE": lambda i, x: 0 if i >= 32 else (x >> (8 * (31 - i))) & 0xFF,
    "SIGNEXTEND": lambda b, x: _signextend(b, x),
}


def _trunc_div(a: int, b: int) -> int:
    quotient = abs(a) // abs(b)
    return -quotient if (a < 0) != (b < 0) else quotient


def _wrap_signed(value: int) -> int:
    return value & MASK


def _signextend(byte_index: int, value: int) -> int:
    if byte_index >= 31:
        return value
    bit = 8 * (byte_index + 1) - 1
    mask = (1 << (bit + 1)) - 1
    if value & (1 << bit):
        return value | (MASK ^ mask)
    return value & mask


def run(
    code: bytes,
    *,
    calldata: bytes = b"",
    storage: Optional[dict[int, int]] = None,
    caller: int = 0xCAFE,
    address: int = 0xBEEF,
    value: int = 0,
    gas: int = 100_000,
    env: Optional[dict[str, int]] = None,
    max_steps: int = 20_000,
) -> Outcome:
    """Execute one message on the modelled subset. Raises :class:`Unsupported`."""
    ops, jumpdests = decode(code)
    env = dict(env or {})
    state = State(storage=dict(storage or {}))
    steps = 0
    while True:
        if steps >= max_steps:
            return Outcome(False, b"", dict(state.storage), steps, "step-limit")
        steps += 1
        if state.pc not in ops:
            return Outcome(False, b"", dict(state.storage), steps, "pc-out-of-code")
        name, imm, size = ops[state.pc]
        state.pc += 1 + size

        if name.startswith("PUSH"):
            state.push(imm)
        elif name.startswith("DUP"):
            depth = int(name[3:])
            if len(state.stack) < depth:
                raise Unsupported("stack-underflow", state.pc)
            state.push(state.stack[-depth])
        elif name.startswith("SWAP"):
            depth = int(name[4:]) + 1
            if len(state.stack) < depth:
                raise Unsupported("stack-underflow", state.pc)
            state.stack[-1], state.stack[-depth] = state.stack[-depth], state.stack[-1]
        elif name.startswith("LOG"):
            _ = [state.pop() for _ in range(int(name[3:]) + 2)]
        elif name in _BINARY:
            a, b = state.pop(), state.pop()
            state.push(_BINARY[name](a, b))
        elif name == "ADDMOD":
            a, b, n = state.pop(), state.pop(), state.pop()
            state.push(0 if n == 0 else (a + b) % n)
        elif name == "MULMOD":
            a, b, n = state.pop(), state.pop(), state.pop()
            state.push(0 if n == 0 else (a * b) % n)
        elif name == "ISZERO":
            state.push(int(state.pop() == 0))
        elif name == "NOT":
            state.push(MASK ^ state.pop())
        elif name == "POP":
            state.pop()
        elif name == "CALLDATALOAD":
            off = state.pop()
            chunk = calldata[off: off + 32] if off < len(calldata) else b""
            state.push(int.from_bytes(chunk.ljust(32, b"\x00"), "big"))
        elif name == "CALLDATASIZE":
            state.push(len(calldata))
        elif name == "CALLDATACOPY":
            dst, src, size = state.pop(), state.pop(), state.pop()
            for i in range(size):
                byte = calldata[src + i] if src + i < len(calldata) else 0
                _mem_write(state, dst + i, byte)
        elif name == "CODESIZE":
            state.push(len(code))
        elif name == "CODECOPY":
            dst, src, size = state.pop(), state.pop(), state.pop()
            for i in range(size):
                byte = code[src + i] if src + i < len(code) else 0
                _mem_write(state, dst + i, byte)
        elif name == "RETURNDATASIZE":
            state.push(len(state.returndata))
        elif name == "RETURNDATACOPY":
            dst, src, size = state.pop(), state.pop(), state.pop()
            for i in range(size):
                byte = state.returndata[src + i] if src + i < len(state.returndata) else 0
                _mem_write(state, dst + i, byte)
        elif name in ("CALLER", "ORIGIN"):
            state.push(caller)
        elif name == "ADDRESS":
            state.push(address)
        elif name == "CALLVALUE":
            state.push(value)
        elif name == "SELFBALANCE":
            state.push(env.get("balance", 0))
        elif name in ("TIMESTAMP", "NUMBER", "CHAINID", "GASLIMIT", "BASEFEE",
                      "COINBASE", "PREVRANDAO", "GASPRICE", "BLOCKHASH"):
            state.push(int(env.get(name.lower(), 0)))
        elif name == "GAS":
            state.push(max(0, gas - steps))
        elif name == "PC":
            state.push(state.pc - 1)
        elif name == "MSIZE":
            state.push(32 * (max(state.memory) // 32 + 1) if state.memory else 0)
        elif name == "MLOAD":
            off = state.pop()
            state.push(_mem_read(state, off, 32))
        elif name == "MSTORE":
            off, val = state.pop(), state.pop()
            for i in range(32):
                _mem_write(state, off + i, (val >> (8 * (31 - i))) & 0xFF)
        elif name == "MSTORE8":
            off, val = state.pop(), state.pop()
            _mem_write(state, off, val & 0xFF)
        elif name == "MCOPY":
            dst, src, size = state.pop(), state.pop(), state.pop()
            chunk = bytes(_mem_read(state, src, 1) for _ in range(size))
            for i, byte in enumerate(chunk):
                _mem_write(state, dst + i, byte)
        elif name == "KECCAK256":
            off, size = state.pop(), state.pop()
            data = bytes(_mem_read(state, off + i, 1) for i in range(size))
            state.push(int.from_bytes(keccak256(data), "big"))
        elif name == "SLOAD":
            slot = state.pop()
            state.push(state.storage.get(slot, 0))
        elif name == "SSTORE":
            slot, val = state.pop(), state.pop()
            state.storage[slot] = val
        elif name == "TLOAD":
            slot = state.pop()
            state.push(env.get(f"tstore:{slot}", 0))
        elif name == "TSTORE":
            slot, val = state.pop(), state.pop()
            env[f"tstore:{slot}"] = val
        elif name == "JUMP":
            dest = state.pop()
            if dest not in jumpdests:
                return Outcome(True, b"", dict(state.storage), steps, "bad-jump")
            state.pc = dest
        elif name == "JUMPI":
            dest, cond = state.pop(), state.pop()
            if cond:
                if dest not in jumpdests:
                    return Outcome(True, b"", dict(state.storage), steps, "bad-jump")
                state.pc = dest
        elif name == "JUMPDEST":
            pass
        elif name == "STOP":
            return Outcome(False, b"", dict(state.storage), steps)
        elif name in ("RETURN", "REVERT"):
            off, size = state.pop(), state.pop()
            data = bytes(_mem_read(state, off + i, 1) for i in range(size))
            return Outcome(name == "REVERT", data, dict(state.storage), steps)
        elif name == "INVALID":
            return Outcome(True, b"", dict(state.storage), steps, "invalid")
        elif name in ("CALL", "CALLCODE", "DELEGATECALL", "STATICCALL"):
            raise Unsupported(name, state.pc)
        elif name in ("CREATE", "CREATE2", "SELFDESTRUCT"):
            raise Unsupported(name, state.pc)
        else:
            raise Unsupported(name, state.pc)


def _mem_write(state: State, offset: int, byte: int) -> None:
    word, shift = divmod(offset, 32)
    current = state.memory.get(word, 0)
    current &= ~(0xFF << (8 * (31 - shift)))
    current |= (byte & 0xFF) << (8 * (31 - shift))
    state.memory[word] = current


def _mem_read(state: State, offset: int, size: int) -> int:
    value = 0
    for i in range(size):
        word, shift = divmod(offset + i, 32)
        value = (value << 8) | ((state.memory.get(word, 0) >> (8 * (31 - shift))) & 0xFF)
    return value
