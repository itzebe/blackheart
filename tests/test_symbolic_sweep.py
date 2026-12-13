"""The oracle sweeps every selector and reports a verdict per function."""

from __future__ import annotations

from blackheart.symbolic.property import sweep


def _dispatcher() -> bytes:
    # selector == 0xaabbccdd -> SSTORE(5,1) STOP, else REVERT
    return bytes.fromhex("60003560e01c63aabbccdd1460145760006000fd5b600160055500")


def test_sweep_flags_the_writing_selector_only():
    rows = sweep(_dispatcher(), [0xAABBCCDD, 0x11223344], "storage-unchanged:5")
    by = {r["selector"]: r["status"] for r in rows}
    assert by[hex(0xAABBCCDD)] == "VIOLATED"
    assert by[hex(0x11223344)] == "HOLDS_WITHIN_BOUND"
