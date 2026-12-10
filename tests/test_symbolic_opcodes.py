"""Every opcode is exact when concrete and sound when symbolic.

Sound symbolic means a verified witness or a named ``unsupported`` -- never a
silent single representative value. The bounded memory/storage model enumerates
a small declared key/offset domain; a wide or unbounded one halts.
"""

from __future__ import annotations

from blackheart.deployed import keccak256
from blackheart.evmworld import Account, World, execute_message
from blackheart.symbolic.evm import ATTACKER, MASK, SELF, explore, find_witness
from blackheart.symbolic.poc import witness_poc


def _push32(value: int) -> bytes:
    return bytes([0x7F]) + (value & MASK).to_bytes(32, "big")


def _return_top(code: bytes) -> bytes:
    """Append ``PUSH1 0 MSTORE PUSH1 32 PUSH1 0 RETURN`` (return the top word)."""
    return code + bytes([0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xF3])


def _run(code: bytes, calldata: bytes = b"") -> tuple[bool, int]:
    world = World({SELF: Account(code=code)})
    result = execute_message(world, caller=ATTACKER, to=SELF, calldata=calldata)
    return result.succeeded, int.from_bytes(result.return_data, "big")


def _replay(code: bytes, witness: dict) -> int:
    word = witness["cd0"] & MASK
    world = World({SELF: Account(code=code)})
    result = execute_message(world, caller=ATTACKER, to=SELF,
                             calldata=word.to_bytes(32, "big"))
    assert result.succeeded, result.to_dict()
    return int.from_bytes(result.return_data, "big")


# --------------------------------------------------------------------------- #
# Concrete exactness
# --------------------------------------------------------------------------- #

def test_byte_concrete_is_exact():
    code = _push32(0xAB << 248) + bytes([0x60, 0x00, 0x1A])  # PUSH1 0; BYTE
    ok, out = _run(_return_top(code))
    assert ok and out == 0xAB


def test_signextend_concrete_is_exact():
    code = bytes([0x60, 0xFF, 0x60, 0x00, 0x0B])  # PUSH1 0xFF; PUSH1 0; SIGNEXTEND
    ok, out = _run(_return_top(code))
    assert ok and out == MASK


def test_exp_concrete_is_exact():
    code = bytes([0x60, 0x03, 0x60, 0x02, 0x0A])  # PUSH1 3; PUSH1 2; EXP
    ok, out = _run(_return_top(code))
    assert ok and out == 8


def test_sha3_concrete_is_exact():
    value = 0x42
    code = _push32(value) + bytes([0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0x20])
    ok, out = _run(_return_top(code))
    assert ok and out == int.from_bytes(keccak256(value.to_bytes(32, "big")), "big")


def test_mstore_mload_concrete_is_exact():
    code = _push32(0x42) + bytes([0x60, 0x20, 0x52, 0x60, 0x20, 0x51])
    ok, out = _run(_return_top(code))
    assert ok and out == 0x42


def test_sstore_sload_concrete_is_exact():
    code = _push32(0x42) + bytes([0x60, 0x05, 0x55, 0x60, 0x05, 0x54])
    ok, out = _run(_return_top(code))
    assert ok and out == 0x42


def test_tstore_tload_concrete_is_exact():
    code = _push32(0x42) + bytes([0x60, 0x05, 0x5D, 0x60, 0x05, 0x5C])
    ok, out = _run(_return_top(code))
    assert ok and out == 0x42


# --------------------------------------------------------------------------- #
# Symbolic soundness -- a wide/unbounded operand halts as a named unsupported
# --------------------------------------------------------------------------- #

def test_symbolic_byte_is_unsupported_not_wrong():
    code = _push32(0xAB << 248) + bytes([0x60, 0x00, 0x35, 0x1A])
    exploration = explore(code, inputs={"cd0": (0, 31)})
    assert "0x1a(symbolic)" in exploration.unsupported


def test_symbolic_signextend_is_unsupported_not_wrong():
    code = _push32(0xFF) + bytes([0x60, 0x00, 0x35, 0x0B])
    exploration = explore(code, inputs={"cd0": (0, 31)})
    assert "0x0b(symbolic)" in exploration.unsupported


def test_symbolic_exp_is_unsupported_not_wrong():
    code = bytes([0x60, 0x03]) + bytes([0x60, 0x00, 0x35, 0x0A])
    exploration = explore(code, inputs={"cd0": (0, 100)})
    assert "0x0a(symbolic)" in exploration.unsupported


def test_symbolic_sha3_offset_is_unsupported_not_wrong():
    code = bytes([0x60, 0x20, 0x60, 0x00, 0x35, 0x20])  # PUSH1 32; CALLDATALOAD; SHA3
    exploration = explore(code, inputs={"cd0": (0, 64)})
    assert "sha3(symbolic)" in exploration.unsupported


def test_symbolic_memory_sha3_is_unsupported_not_wrong():
    # Store a symbolic word at memory[0], then SHA3(0, 32): the memory is symbolic.
    code = bytes([0x60, 0x00, 0x35, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0x20])
    exploration = explore(code, inputs={"cd0": (0, 100)})
    assert "sha3(symbolic memory)" in exploration.unsupported


def test_a_wide_symbolic_storage_key_is_unsupported_not_wrong():
    code = bytes([0x60, 0x00, 0x35, 0x54])  # CALLDATALOAD; SLOAD
    exploration = explore(code, inputs={"cd0": (0, 100_000)})
    assert "sload(symbolic key)" in exploration.unsupported


def test_a_wide_symbolic_memory_offset_is_unsupported_not_wrong():
    code = bytes([0x60, 0x00, 0x35, 0x51])  # CALLDATALOAD; MLOAD
    exploration = explore(code, inputs={"cd0": (0, 100_000)})
    assert "mload(symbolic offset)" in exploration.unsupported


# --------------------------------------------------------------------------- #
# Bounded symbolic keys/offsets -- a small domain is enumerated, not guessed
# --------------------------------------------------------------------------- #

def test_bounded_symbolic_memory_offset_is_enumerated():
    # Store 0x42 at memory[cd0], load memory[cd0] back; cd0 in {0, 32}.
    code = (_push32(0x42) + bytes([0x60, 0x00, 0x35, 0x52])
            + bytes([0x60, 0x00, 0x35, 0x51])
            + bytes([0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xF3]))
    exploration = explore(code, inputs={"cd0": (0, 32)}, max_paths=32)
    witnesses = find_witness(exploration)
    assert witnesses, exploration.unsupported
    for witness in witnesses:
        assert witness["cd0"] in (0, 32)
        assert _replay(code, witness) == 0x42


def test_bounded_symbolic_storage_key_is_enumerated():
    # Store 0x42 at slot cd0, read it back; cd0 in {0, 1, 2}.
    code = (_push32(0x42) + bytes([0x60, 0x00, 0x35, 0x55])
            + bytes([0x60, 0x00, 0x35, 0x54])
            + bytes([0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xF3]))
    exploration = explore(code, inputs={"cd0": (0, 2)}, max_paths=32)
    witnesses = find_witness(exploration)
    assert witnesses, exploration.unsupported
    for witness in witnesses:
        assert witness["cd0"] in (0, 1, 2)
        assert _replay(code, witness) == 0x42


def test_bounded_symbolic_transient_key_is_enumerated():
    code = (_push32(0x42) + bytes([0x60, 0x00, 0x35, 0x5D])
            + bytes([0x60, 0x00, 0x35, 0x5C])
            + bytes([0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xF3]))
    exploration = explore(code, inputs={"cd0": (0, 2)}, max_paths=32)
    witnesses = find_witness(exploration)
    assert witnesses, exploration.unsupported
    for witness in witnesses:
        assert _replay(code, witness) == 0x42


# --------------------------------------------------------------------------- #
# External calls / contract creation -- named, never a bare opcode
# --------------------------------------------------------------------------- #

def test_external_calls_and_creates_are_modelled_or_unsupported():
    # CALL/CALLCODE/STATICCALL/CREATE/CREATE2 are bounded models (a symbolic
    # success/address), recorded in ``notes``; DELEGATECALL stays unsupported.
    for opcode, name in ((0xF0, "create"), (0xF1, "call"), (0xF2, "callcode"),
                         (0xF5, "create2"), (0xFA, "staticcall")):
        code = bytes([0x60, 0x00] * 7 + [opcode])
        exploration = explore(code)
        assert any(f"external-call:{name}" in n for n in exploration.notes), name
        assert not exploration.unsupported, name
    delegate = explore(bytes([0x60, 0x00] * 7 + [0xF4]))
    assert "delegatecall(external)" in delegate.unsupported


def test_a_bounded_symbolic_witness_renders_a_runnable_poc():
    code = (_push32(0x42) + bytes([0x60, 0x00, 0x35, 0x55])
            + bytes([0x60, 0x00, 0x35, 0x54])
            + bytes([0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xF3]))
    exploration = explore(code, inputs={"cd0": (0, 2)}, max_paths=32)
    witness = find_witness(exploration)[0]
    poc = witness_poc(code, witness, expect_revert=False)
    assert poc.calldata
    assert 'hex"' in poc.render()
    # The derived calldata reproduces the terminal state on the concrete EVM.
    world = World({SELF: Account(code=code)})
    result = execute_message(world, caller=ATTACKER, to=SELF, calldata=poc.calldata)
    assert result.succeeded
    assert int.from_bytes(result.return_data, "big") == 0x42

