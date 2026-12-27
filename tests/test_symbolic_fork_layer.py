"""Reproduction is labelled by layer; the anvil fork is an optional cross-check."""

from __future__ import annotations

from blackheart.symbolic.evm import explore
from blackheart.symbolic.property import reproduce


def _writes_slot_5() -> bytes:
    return bytes.fromhex("60003560e01c63aabbccdd1460145760006000fd5b600160055500")


def test_reproduction_reports_its_layer():
    top = 0xAABBCCDD << 224
    r = explore(_writes_slot_5(), inputs={"cd0": (top, top)})
    rep = reproduce(r, "storage-unchanged:5", _writes_slot_5())
    assert rep.status == "REPRODUCED"
    assert rep.layer == "local-evm"           # never claimed as a chain fork
    assert rep.to_dict()["layer"] == "local-evm"


def test_fork_cross_check_is_honest_about_availability():
    top = 0xAABBCCDD << 224
    r = explore(_writes_slot_5(), inputs={"cd0": (top, top)})
    rep = reproduce(r, "storage-unchanged:5", _writes_slot_5(), fork=True)
    assert rep.fork is not None
    # anvil absent -> UNAVAILABLE, never a false "anvil" claim
    assert rep.fork["engine"] in ("anvil", "UNAVAILABLE")
