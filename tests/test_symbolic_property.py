"""The property oracle must turn an exploration into a verdict, never a false pass."""

from __future__ import annotations

import pytest

from blackheart.symbolic.evm import explore
from blackheart.symbolic.property import check_property, parse_property


def _writes_slot_5() -> bytes:
    """selector == 0xaabbccdd -> SSTORE(5,1) STOP, else REVERT."""
    return bytes.fromhex("60003560e01c63aabbccdd1460145760006000fd5b600160055500")


def test_a_reachable_storage_write_violates_storage_unchanged():
    top = 0xAABBCCDD << 224
    result = explore(_writes_slot_5(), inputs={"cd0": (top, top)})
    verdict = check_property(result, "storage-unchanged:5")
    assert verdict.status == "VIOLATED"
    assert verdict.witness["storage[5]"] == 1


def test_a_non_matching_selector_holds_within_bound():
    other = 0x11223344 << 224
    result = explore(_writes_slot_5(), inputs={"cd0": (other, other)})
    verdict = check_property(result, "storage-unchanged:5")
    assert verdict.status == "HOLDS_WITHIN_BOUND"


def test_an_unmodelled_path_is_incomplete_never_holding():
    # calldataload(cd0) uses a symbolic offset -> unsupported; the oracle must
    # not claim the property holds while a path is partial.
    code = bytes.fromhex("60003535600055")
    result = explore(code, inputs={"cd0": (0, 10)})
    verdict = check_property(result, "storage-unchanged:0")
    assert verdict.status != "HOLDS_WITHIN_BOUND"


def test_storage_equals_detects_a_wrong_value():
    top = 0xAABBCCDD << 224
    result = explore(_writes_slot_5(), inputs={"cd0": (top, top)})
    assert check_property(result, "storage-equals:5:2").status == "VIOLATED"
    assert check_property(result, "storage-equals:5:1").status != "VIOLATED"


def test_parse_property_rejects_nonsense():
    with pytest.raises(ValueError):
        parse_property("storage-unchanged")
    with pytest.raises(ValueError):
        parse_property("nonsense")


# --- authorization oracle: symbolic caller + seeded owner slot -------------

def _guarded() -> bytes:
    """require(caller == sload(0)); storage[1] = 1; stop."""
    return bytes.fromhex("6000543314600d5760006000fd5b600160015500")


def _unguarded() -> bytes:
    """storage[1] = 1; stop (no caller check)."""
    return bytes.fromhex("600160015500")


def test_guarded_owner_slot_holds_for_the_attacker():
    r = explore(_guarded(), inputs={"caller": (0xA11CE, 0xA11CE)},
                initial_storage={0: 0xC0DE})
    assert check_property(r, "storage-unchanged:1").status == "HOLDS_WITHIN_BOUND"


def test_guarded_owner_slot_changes_for_the_owner():
    r = explore(_guarded(), inputs={"caller": (0xC0DE, 0xC0DE)},
                initial_storage={0: 0xC0DE})
    assert check_property(r, "storage-unchanged:1").status == "VIOLATED"


def test_unguarded_write_violates_for_the_attacker():
    r = explore(_unguarded(), inputs={"caller": (0xA11CE, 0xA11CE)})
    assert check_property(r, "storage-unchanged:1").status == "VIOLATED"
