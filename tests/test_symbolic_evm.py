"""The bytecode symbolic executor must reach a numeric window and clear its twin."""

from __future__ import annotations

from blackheart.evmworld import Account, World, execute_message
from blackheart.symbolic.evm import explore, find_witness
from blackheart.symbolic.expr import Const, Var, gt, le


def _window_code() -> bytes:
    """Revert iff 750 < calldata[0] <= 800."""
    return bytes([
        0x60, 0x00,              # PUSH1 0
        0x35,                    # CALLDATALOAD     [x]
        0x61, 0x02, 0xEE,        # PUSH2 750        [x, 750]
        0x10,                    # LT               [750 < x]
        0x60, 0x00,              # PUSH1 0
        0x35,                    # CALLDATALOAD     [cond, x]
        0x61, 0x03, 0x20,        # PUSH2 800        [cond, x, 800]
        0x10,                    # LT               [cond, 800 < x]
        0x15,                    # ISZERO           [cond, x <= 800]
        0x16,                    # AND
        0x60, 0x14,              # PUSH1 20
        0x57,                    # JUMPI
        0x00,                    # STOP
        0x5B,                    # JUMPDEST (20)
        0x60, 0x00,              # PUSH1 0
        0x60, 0x00,              # PUSH1 0
        0xFD,                    # REVERT
    ])


def _guarded_code() -> bytes:
    """Revert iff calldata[0] > 800."""
    return bytes([
        0x60, 0x00,              # PUSH1 0
        0x35,                    # CALLDATALOAD
        0x61, 0x03, 0x20,        # PUSH2 800
        0x10,                    # LT               -> 800 < x
        0x60, 0x0B,              # PUSH1 11
        0x57,                    # JUMPI
        0x00,                    # STOP
        0x5B,                    # JUMPDEST (11)
        0x60, 0x00,
        0x60, 0x00,
        0xFD,                    # REVERT
    ])


def _window_goal():
    return [gt(Var("cd0"), 750), le(Var("cd0"), 800)]


def test_the_ladder_finds_a_concrete_input_inside_the_window():
    result = explore(_window_code(), inputs={"cd0": (0, 1000)})
    witnesses = find_witness(result, reverted=True, extra=_window_goal())
    assert witnesses, "the symbolic executor must reach the revert window"
    value = witnesses[0]["cd0"]
    assert 750 < value <= 800


def test_the_guarded_twin_is_unreachable_for_the_same_goal():
    result = explore(_guarded_code(), inputs={"cd0": (0, 1000)})
    assert find_witness(result, reverted=True, extra=_window_goal()) == []


def test_the_witness_reproduces_on_the_concrete_interpreter():
    value = find_witness(explore(_window_code(), inputs={"cd0": (0, 1000)}),
                         reverted=True, extra=_window_goal())[0]["cd0"]
    calldata = int(value).to_bytes(32, "big")

    vuln = World({0x1: Account(code=_window_code())})
    assert not execute_message(vuln, caller=0x2, to=0x1, calldata=calldata).succeeded

    guarded = World({0x1: Account(code=_guarded_code())})
    assert execute_message(guarded, caller=0x2, to=0x1, calldata=calldata).succeeded


def test_an_unsupported_opcode_is_reported_not_treated_as_safe():
    result = explore(bytes([0x20]))  # SHA3
    assert "0x20" in result.unsupported
    assert result.paths and result.paths[0].halt.startswith("unsupported")


def test_constant_bitwise_and_folds_and_symbolic_masks_are_refused():
    folded = explore(bytes([0x60, 0x0F, 0x60, 0xFF, 0x16, 0x00]))
    assert folded.paths and folded.paths[0].halt == "stop"
    assert folded.paths[0].stack[-1] == Const(15)

    masked = explore(bytes([0x60, 0x00, 0x35, 0x60, 0xFF, 0x16, 0x00]),
                     inputs={"cd0": (0, 255)})
    assert "0x16" in masked.unsupported


def test_an_undecidable_path_yields_no_witness():
    # Revert iff x*x == 2: no integer solution, and the solver must not guess.
    code = bytes([
        0x60, 0x00, 0x35,        # PUSH1 0 CALLDATALOAD
        0x80, 0x02,              # DUP1 MUL
        0x60, 0x02, 0x14,        # PUSH1 2 EQ
        0x60, 0x0A, 0x57,        # PUSH1 10 JUMPI
        0x00,                    # STOP
        0x5B,                    # JUMPDEST (10)
        0x60, 0x00, 0x60, 0x00, 0xFD,
    ])
    result = explore(code, inputs={"cd0": (0, 100)})
    assert find_witness(result, reverted=True) == []
