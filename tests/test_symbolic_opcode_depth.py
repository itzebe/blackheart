"""Depth of the bytecode symbolic executor: exact concrete, sound symbolic.

Every opcode below is either folded exactly when its inputs are concrete, or
halted with a named ``unsupported`` reason when an input is symbolic. A halt is
sound (the path is reported, never given a guessed value); a silent wrong value
would not be. This pins both halves for the closed-component opcodes.
"""

from __future__ import annotations

from blackheart.deployed import keccak256
from blackheart.symbolic.evm import MASK, Const, explore


def _final(code: bytes) -> Const:
    result = explore(code)
    assert result.paths and result.paths[0].halt == "stop"
    return result.paths[0].stack[-1]


def _symbolic_halt(code: bytes, token: str) -> None:
    result = explore(code, inputs={"cd0": (0, 1_000)})
    assert result.paths, "the path must be reported, not dropped"
    halt = result.paths[0].halt
    assert halt.startswith("unsupported:"), halt
    assert any(token in u or token in halt for u in result.unsupported), (
        token, halt, result.unsupported)


# -- 0x1a BYTE ---------------------------------------------------------------

def test_byte_is_exact_on_concrete_and_unsupported_on_symbolic():
    # BYTE 0 of 0xAB00...00 is 0xAB; BYTE 31 of 0x...CD is 0xCD.
    high = bytes([0x7F]) + b"\xab" + b"\x00" * 31 + bytes([0x60, 0x00, 0x1A, 0x00])
    assert _final(high) == Const(0xAB)
    low = bytes([0x60, 0xCD, 0x60, 0x1F, 0x1A, 0x00])
    assert _final(low) == Const(0xCD)
    # symbolic index
    _symbolic_halt(bytes([0x60, 0x01, 0x60, 0x00, 0x35, 0x1A, 0x00]), "0x1a")
    # symbolic value
    _symbolic_halt(bytes([0x60, 0x00, 0x35, 0x60, 0x1F, 0x1A, 0x00]), "0x1a")


# -- 0x0b SIGNEXTEND ---------------------------------------------------------

def test_signextend_is_exact_on_concrete_and_unsupported_on_symbolic():
    # sign-extend the low byte 0xFF -> all ones.
    assert _final(bytes([0x60, 0xFF, 0x60, 0x00, 0x0B, 0x00])) == Const(MASK)
    # byte index >= 32 leaves the value untouched.
    assert _final(bytes([0x60, 0x12, 0x60, 0x20, 0x0B, 0x00])) == Const(0x12)
    _symbolic_halt(bytes([0x60, 0x01, 0x60, 0x00, 0x35, 0x0B, 0x00]), "0x0b")


# -- memory (0x51 / 0x52) ----------------------------------------------------

def test_mstore_then_mload_round_trips_and_symbolic_offset_halts():
    code = bytes([0x60, 0x42, 0x60, 0x00, 0x52, 0x60, 0x00, 0x51, 0x00])
    assert _final(code) == Const(0x42)
    _symbolic_halt(bytes([0x60, 0x00, 0x35, 0x51, 0x00]), "mload")
    _symbolic_halt(bytes([0x60, 0x07, 0x60, 0x00, 0x35, 0x52, 0x00]), "mstore")


# -- storage (0x54 / 0x55) and transient (0x5c / 0x5d) ----------------------

def test_storage_round_trips_and_symbolic_key_halts():
    code = bytes([0x60, 0x09, 0x60, 0x00, 0x55, 0x60, 0x00, 0x54, 0x00])
    assert _final(code) == Const(0x09)
    _symbolic_halt(bytes([0x60, 0x00, 0x35, 0x54, 0x00]), "sload")
    _symbolic_halt(bytes([0x60, 0x01, 0x60, 0x00, 0x35, 0x55, 0x00]), "sstore")


def test_transient_round_trips_and_symbolic_key_halts():
    code = bytes([0x60, 0x0A, 0x60, 0x00, 0x5D, 0x60, 0x00, 0x5C, 0x00])
    assert _final(code) == Const(0x0A)
    _symbolic_halt(bytes([0x60, 0x00, 0x35, 0x5C, 0x00]), "tload")
    _symbolic_halt(bytes([0x60, 0x01, 0x60, 0x00, 0x35, 0x5D, 0x00]), "tstore")


# -- 0x20 SHA3 and 0x0a EXP --------------------------------------------------

def test_sha3_of_concrete_memory_is_exact_and_symbolic_halts():
    # hash 32 bytes of memory written with 0x01.
    code = bytes([0x60, 0x01, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0x20, 0x00])
    expected = int.from_bytes(keccak256((1).to_bytes(32, "big")), "big")
    assert _final(code) == Const(expected)
    _symbolic_halt(bytes([0x60, 0x20, 0x60, 0x00, 0x35, 0x20, 0x00]), "sha3")


def test_exp_is_exact_on_concrete_and_unsupported_on_symbolic():
    assert _final(bytes([0x60, 0x03, 0x60, 0x02, 0x0A, 0x00])) == Const(8)
    _symbolic_halt(bytes([0x60, 0x02, 0x60, 0x00, 0x35, 0x0A, 0x00]), "0x0a")


# -- external calls (0xf1 / 0xf4 / 0xf5) -------------------------------------

def test_external_calls_are_modelled_or_unsupported():
    # CALL/CREATE2/STATICCALL are bounded models (a symbolic success/address,
    # recorded in notes); DELEGATECALL stays unsupported (caller storage).
    for opcode, name in (("0xf1", "call"), ("0xf5", "create2"), ("0xfa", "staticcall")):
        result = explore(bytes([0x60, 0x00] * 7 + [int(opcode, 16)]))
        assert any(f"external-call:{name}" in n for n in result.notes), name
        assert not result.unsupported, name
    _symbolic_halt(bytes([0x60, 0x00] * 7 + [0xF4]), "delegatecall(external)")
