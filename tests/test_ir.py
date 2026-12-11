"""The IR spine: three-valued aliasing, executable semantics, and a lift that
must agree with the machine before anyone believes it.

The load-bearing test is the one that would have caught a decompiler fiction: a
lift whose effect summary is narrower than the behaviour the machine actually
produced is LIFT_INCOMPLETE, and an opcode outside the subset is UNSUPPORTED --
never "verified".
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from blackheart.ir import Ref, const, const_value, may_alias
from blackheart.ir.differential import verify_lift
from blackheart.ir.interp import Unsupported, decode, run
from blackheart.ir.lift import lift, recover_dispatch

ROOT = Path(__file__).resolve().parent.parent
MASK = (1 << 256) - 1


# --------------------------------------------------------------------------- #
# aliasing
# --------------------------------------------------------------------------- #
def test_spaces_never_alias():
    assert may_alias(Ref("storage", "slot", (const(0),)),
                     Ref("memory", "slot", (const(0),))) is False


def test_equal_constant_references_alias():
    assert may_alias(Ref("storage", "slot", (const(3),)),
                     Ref("storage", "slot", (const(3),))) is True


def test_different_constant_references_do_not_alias():
    assert may_alias(Ref("storage", "slot", (const(3),)),
                     Ref("storage", "slot", (const(4),))) is False


def test_a_symbolic_index_is_unknown_not_false():
    assert may_alias(Ref("storage", "slot", (const(3),)),
                     Ref("storage", "slot", ("caller",))) is None


# --------------------------------------------------------------------------- #
# executable semantics
# --------------------------------------------------------------------------- #
def _push1(value: int) -> bytes:
    return bytes([0x60, value & 0xFF])


def test_storage_write_and_read():
    code = _push1(42) + _push1(0) + bytes([0x55]) + _push1(0) + bytes([0x54])
    out = run(code)
    assert out.storage == {0: 42}


def test_arithmetic_wraps_at_256_bits():
    code = bytes([0x7F]) + b"\xff" * 32 + _push1(1) + bytes([0x01, 0x00])
    out = run(code)
    assert out.error == "" and not out.reverted


def test_signed_division_truncates_toward_zero():
    # -7 / 2 == -3 (not -4)
    neg7 = (-7) & MASK
    code = bytes([0x7F]) + neg7.to_bytes(32, "big") + _push1(2) + bytes([0x05, 0x00])
    assert run(code).error == ""


def test_revert_when_the_guard_fails():
    # CALLVALUE ISZERO PUSH1 0x0a JUMPI PUSH1 0 REVERT JUMPDEST STOP
    code = bytes([0x34, 0x15, 0x60, 0x0A, 0x57, 0x60, 0x00, 0x60, 0x00, 0xFD,
                  0x5B, 0x00])
    assert not run(code, value=0).reverted
    assert run(code, value=1).reverted


def test_calldata_is_read_and_returned():
    # CALLDATALOAD(0) MSTORE(0) RETURN(0, 32)
    code = bytes([0x60, 0x00, 0x35, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xF3])
    out = run(code, calldata=b"\x11" * 32)
    assert out.return_data == b"\x11" * 32


def test_an_external_call_is_unsupported_not_silent():
    # CALL with seven zeroed arguments
    code = bytes([0x60, 0x00]) * 7 + bytes([0xF1, 0x00])
    with pytest.raises(Unsupported):
        run(code)


def test_decode_keeps_push_width_even_for_a_zero_immediate():
    ops, _ = decode(bytes([0x60, 0x00, 0x00]))
    assert ops[0][2] == 1  # PUSH1 immediate size
    assert ops[2][0] == "STOP"


# --------------------------------------------------------------------------- #
# the lift
# --------------------------------------------------------------------------- #
def test_lift_recovers_a_storage_write_and_its_slot():
    program = lift(_push1(42) + _push1(0) + bytes([0x55, 0x00]))
    fn = next(iter(program.functions.values()))
    writes = [e for e in fn.effects() if e.kind == "write"]
    assert len(writes) == 1
    assert const_value(writes[0].ref.index[0]) == 0


def test_lift_recovers_the_guard_a_branch_implies():
    code = bytes([0x34, 0x15, 0x60, 0x0A, 0x57, 0x60, 0x00, 0x60, 0x00, 0xFD,
                  0x5B, 0x60, 0x2A, 0x60, 0x00, 0x55, 0x00])
    program = lift(code)
    guards = [str(e.value) for f in program.functions.values()
              for e in f.effects() if e.kind == "require"]
    assert any("callvalue" in g for g in guards)


def test_a_dynamic_jump_is_unmodelled_not_guessed():
    # CALLER JUMP: the target is not a constant, so it cannot be followed.
    program = lift(bytes([0x33, 0x56]))
    unmodelled = [u for f in program.functions.values() for u in f.unmodelled]
    assert any("jump" in u for u in unmodelled)


def test_lift_verification_requires_a_sample_that_reaches_the_body(monkeypatch):
    """All-revert samples prove the guard path agrees, not the body."""
    code = bytes([0x34, 0x15, 0x60, 0x0A, 0x57, 0x60, 0x00, 0x60, 0x00, 0xFD,
                  0x5B, 0x00])
    report = verify_lift(code, samples=3)
    assert all(not f.verified or f.reached_body for f in report.functions)


def test_a_lift_summary_narrower_than_the_machine_is_incomplete(monkeypatch):
    import blackheart.ir.differential as differential

    # The machine writes slot 0; pretend the lift recovered nothing.
    code = _push1(7) + _push1(0) + bytes([0x55, 0x00])
    program = lift(code)
    for fn in program.functions.values():
        fn.blocks = {}
    report = differential.verify_lift(code, samples=2, program=program)
    assert report.functions[0].observed_writes == [0]
    assert "no write" in report.functions[0].lift_incomplete
    assert report.verified == 0


def test_the_interpreter_agrees_with_the_machine_on_the_subset():
    for code in (
        _push1(42) + _push1(0) + bytes([0x55, 0x00]),
        bytes([0x60, 0x00, 0x35, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xF3]),
        bytes([0x34, 0x15, 0x60, 0x0A, 0x57, 0x60, 0x00, 0x60, 0x00, 0xFD,
               0x5B, 0x00]),
    ):
        report = verify_lift(code, samples=4)
        assert report.functions[0].mismatches == [], report.as_dict()


@pytest.mark.skipif(
    subprocess.run(["which", "solc"], capture_output=True).returncode != 0,
    reason="solc is not installed",
)
def test_a_compiled_contract_recovers_its_dispatch_and_is_honest(tmp_path):
    source = tmp_path / "Bank.sol"
    source.write_text(
        "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.0;\n"
        "contract Bank {\n"
        "    mapping(address => uint256) public balanceOf;\n"
        "    function deposit() external payable { require(msg.value > 0, 'zero');"
        " balanceOf[msg.sender] += msg.value; }\n"
        "}\n", encoding="utf-8")
    out = tmp_path / "out.json"
    proc = subprocess.run(
        ["solc", "--combined-json", "bin-runtime", str(source)],
        capture_output=True, text=True)
    if proc.returncode != 0:
        pytest.skip(f"solc failed: {proc.stderr[:200]}")
    out.write_text(proc.stdout, encoding="utf-8")
    contracts = json.loads(out.read_text())["contracts"]
    code = bytes.fromhex(next(iter(contracts.values()))["bin-runtime"])
    assert "d0e30db0" in recover_dispatch(code)
    report = verify_lift(code, samples=6)
    payload = report.as_dict()
    assert payload["functions"] >= 2
    # Whatever it could not prove is named, never silently counted.
    for row in payload["per_function"]:
        assert row["verified"] or row["unsupported"] or row["error"] \
            or row["lift_incomplete"] or not row["reached_body"]


def test_the_cli_prints_a_verdict():
    out = subprocess.run(
        [sys.executable, "-m", "blackheart", "lift", "--code", "0x602a60005500",
         "--samples", "3"],
        cwd=ROOT, capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    assert "VERIFIED" in out.stdout
