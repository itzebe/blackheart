"""A legacy fallback accepts ether, and the beam sees a callback operation.

Two measured model defects behind the DAO's 2016 reentrancy never being reached
by the directed search: the contract could not be funded (its 0.4 fallback was
called non-payable), and the one operation the attack uses (`splitDAO`, with a
`_proposalID`, a `_newCurator` and a callback) was filtered out of the beam's
alphabet for having no amount-named parameter.
"""

from __future__ import annotations

from blackheart.discovery import certify as C
from blackheart.ingest.solidity import scan_source

LEGACY = """
contract Vault {
    function () returns (bool) {
        if (now > 0) { throw; }
        return true;
    }
}
"""

MODERN = """
pragma solidity ^0.8.0;
contract Vault {
    fallback() external { }
}
"""


def _fallback(source: str):
    contract = scan_source(source, "Vault.sol")[0]
    return [f for f in contract.functions if f.name == "fallback"][0]


def test_a_pre_05_fallback_is_payable_even_without_the_keyword():
    assert _fallback(LEGACY).mutability == "payable"


def test_a_modern_fallback_without_payable_stays_nonpayable():
    """0.5+ made the keyword meaningful, so it is not assumed there."""
    assert _fallback(MODERN).mutability == "nonpayable"


def _target(*specs):
    class _Target:
        def ops(self):
            return list(specs)

    return _Target()


def test_the_beam_alphabet_includes_a_callback_operation():
    """An operation that calls back to the actor is attack-shaped by construction.

    The DAO's `splitDAO` takes `_proposalID` and `_newCurator` -- no
    amount-named parameter -- so a filter that keeps only amount-named
    operations never tries the one operation the 2016 attack uses.
    """
    from blackheart.invariants.engine import OpSpec

    target = _target(
        OpSpec("V.splitDAO", ["attacker"],
               {"_proposalID": [0, 1], "_newCurator": ["attacker"],
                "__reenter__": ["none", "V.splitDAO"]}),
        OpSpec("V.fallback", ["attacker"], {"__value__": [1, 100]}),
        OpSpec("V.note", ["attacker"], {"text": ["a"]}),
    )
    names = [op.name for op in C._directed_ops(target)]
    assert "V.splitDAO" in names
    assert "V.fallback" in names            # the funding entry, `__value__`
    assert "V.note" not in names            # nothing attack-shaped about it
