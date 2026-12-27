"""Selector discovery and wider keccak enumeration."""

from __future__ import annotations

from blackheart.symbolic.evm import explore
from blackheart.symbolic.property import discover_selectors, sweep


def _dispatcher() -> bytes:
    return bytes.fromhex("60003560e01c63aabbccdd1460145760006000fd5b600160055500")


def test_discover_selectors_finds_the_push4_eq_pair():
    assert discover_selectors(_dispatcher()) == [0xAABBCCDD]


def test_sweep_auto_discovers_selectors():
    rows = sweep(_dispatcher(), None, "storage-unchanged:5")
    assert len(rows) == 1
    assert rows[0]["selector"] == hex(0xAABBCCDD)
    assert rows[0]["status"] == "VIOLATED"


def test_wider_keccak_domain_now_enumerates():
    code = bytes.fromhex("33600052602060002000")  # SHA3 over caller word
    bounded = explore(code, inputs={"caller": (0, 31)})   # 32 values, within cap 64
    assert "sha3(symbolic memory)" not in bounded.unsupported
    wide = explore(code, inputs={"caller": (0, 200)})      # 201 > 64 -> honest halt
    assert "sha3(symbolic memory)" in wide.unsupported
