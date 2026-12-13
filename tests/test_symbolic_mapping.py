"""Symbolic keccak: a mapping key over a small caller domain becomes concrete."""

from __future__ import annotations

from blackheart.symbolic.evm import explore


def test_sha3_forks_over_a_symbolic_memory_word():
    # CALLER; MSTORE(0, caller); SHA3(0, 32); STOP
    code = bytes.fromhex("33600052602060002000")
    r = explore(code, inputs={"caller": (0xA11CE, 0xA11CE)})
    assert "sha3(symbolic memory)" not in r.unsupported
    assert any(p.halt == "stop" for p in r.paths)


def test_sha3_stays_unsupported_for_an_unbounded_word():
    code = bytes.fromhex("33600052602060002000")
    r = explore(code, inputs={"caller": (0, 2**200)})
    assert "sha3(symbolic memory)" in r.unsupported
