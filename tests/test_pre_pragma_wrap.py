"""A pre-pragma contract is judged by its syntax, not assumed to be 0.8.

The 2016 DAO carries no ``pragma`` at all, so ``_wrap_from_pragma("")`` made the
model use 0.8 arithmetic: ``0 / 0`` raised instead of yielding Solidity 0.4's 0,
which silently aborted every operation that divides by a not-yet-funded
accumulator (the DAO's ``splitDAO`` died on
``DAOpaidOut * rewardTokenToBeMoved / rewardToken[this]`` = 0/0). A no-pragma
surface is now judged by its pre-0.5-only syntax; a modern no-pragma snippet
keeps 0.8 semantics.
"""

import pytest

from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import (
    _derive_wrap, _eval, _surface_pre_05,
)

OLD = """
contract Old {
    uint x;
    function f(uint a) returns (uint) {
        if (a == 0) throw;
        x = x / a;
        return x;
    }
}
"""

MODERN = """
contract New {
    uint x;
    function f(uint a) public view returns (uint) { return x / a; }
}
"""

PRAGMA_04 = """
pragma solidity ^0.4.24;
contract P4 {
    uint x;
    function f(uint a) public returns (uint) { x = x / a; return x; }
}
"""

PRAGMA_08 = """
pragma solidity ^0.8.20;
contract P8 {
    uint x;
    function f(uint a) public view returns (uint) { return x / a; }
}
"""


def _surface(src, name):
    return next(c for c in scan_source(src, "Snippet.sol") if c.name == name)


def test_a_no_pragma_surface_with_pre_05_syntax_is_0_4_arithmetic():
    old = _surface(OLD, "Old")
    assert old.pragma == ""
    assert _surface_pre_05(old) is True
    assert _derive_wrap(old, "") is True


def test_a_modern_no_pragma_surface_keeps_0_8_arithmetic():
    new = _surface(MODERN, "New")
    assert new.pragma == ""
    assert _surface_pre_05(new) is False
    assert _derive_wrap(new, "") is False


def test_a_pragma_still_decides_the_mode():
    assert _derive_wrap(_surface(PRAGMA_04, "P4"), "") is True
    assert _derive_wrap(_surface(PRAGMA_08, "P8"), "") is False


def test_division_by_zero_is_zero_only_under_0_4():
    assert _eval(("bin", "/", ("num", 0), ("num", 0)),
                 {}, "attacker", {}, {"legacy": True}) == 0
    with pytest.raises(ValueError):
        _eval(("bin", "/", ("num", 0), ("num", 0)),
              {}, "attacker", {}, {"legacy": False})
