"""A symbolic VIOLATED witness must replay on the concrete EVM (REPRODUCED)."""

from __future__ import annotations

from blackheart.symbolic.evm import explore
from blackheart.symbolic.property import reproduce


def _writes_slot_5() -> bytes:
    return bytes.fromhex("60003560e01c63aabbccdd1460145760006000fd5b600160055500")


def test_a_violated_witness_replays_on_the_concrete_evm():
    top = 0xAABBCCDD << 224
    r = explore(_writes_slot_5(), inputs={"cd0": (top, top)})
    rep = reproduce(r, "storage-unchanged:5", _writes_slot_5())
    assert rep.status == "REPRODUCED"
    assert rep.final_value == 1


def test_a_held_property_has_nothing_to_reproduce():
    other = 0x11223344 << 224
    r = explore(_writes_slot_5(), inputs={"cd0": (other, other)})
    rep = reproduce(r, "storage-unchanged:5", _writes_slot_5())
    assert rep.status == "NOT_VIOLATED"
