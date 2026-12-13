"""A while loop over a bounded condition is unrolled, not left unmodelled."""

from __future__ import annotations

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize

WHILE_BUG = """
contract WhileBug {
    address[] holders;
    address public owner;
    constructor() { owner = msg.sender; }
    function rotate() external {
        uint i = 0;
        while (i < holders.length) { owner = holders[i]; i++; }
    }
}
"""

WHILE_GUARDED = """
contract WhileGuarded {
    address[] holders;
    address public owner;
    constructor() { owner = msg.sender; }
    function rotate() external {
        require(msg.sender == owner);
        uint i = 0;
        while (i < holders.length) { owner = holders[i]; i++; }
    }
}
"""


def _synth(src: str, name: str):
    c = next(x for x in scan_source(src, name + ".sol") if x.name == name)
    return synthesize(c)


def test_a_while_loop_is_modelled():
    _t, r = _synth(WHILE_BUG, "WhileBug")
    assert r.modelled_ops == ("rotate",)


def test_a_while_loop_bug_is_found_and_the_guarded_twin_is_clean():
    t, _r = _synth(WHILE_BUG, "WhileBug")
    assert certify(t, CertifyConfig()).violations
    tg, _r = _synth(WHILE_GUARDED, "WhileGuarded")
    assert not certify(tg, CertifyConfig()).violations


NESTED_WHILE = (
    "contract NestedWhile { uint total; function f() external { "
    "uint i=0; while (i<2){ uint j=0; while (j<2){ total += 1; j++; } i++; } } }"
)


def test_a_nested_while_loop_is_modelled():
    _t, r = _synth(NESTED_WHILE, "NestedWhile")
    assert r.modelled_ops == ("f",)
