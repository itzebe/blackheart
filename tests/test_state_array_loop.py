"""A loop over a state array must run its body, not be a zero-iteration false clean."""

from __future__ import annotations

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize

LOOP_OWNER = """
contract LoopOwner {
    address[] holders;
    address public owner;
    constructor() { owner = msg.sender; }
    function rotate() external {
        for (uint i = 0; i < holders.length; i++) { owner = holders[i]; }
    }
}
"""

LOOP_OWNER_GUARDED = """
contract LoopOwnerGuarded {
    address[] holders;
    address public owner;
    constructor() { owner = msg.sender; }
    function rotate() external {
        require(msg.sender == owner);
        for (uint i = 0; i < holders.length; i++) { owner = holders[i]; }
    }
}
"""


def _certify(src: str, name: str):
    c = next(x for x in scan_source(src, name + ".sol") if x.name == name)
    target, _report = synthesize(c)
    return certify(target, CertifyConfig())


def test_a_loop_over_a_state_array_runs_and_finds_the_bug():
    res = _certify(LOOP_OWNER, "LoopOwner")
    assert res.violations, "the loop body must run; an empty seed hid the bug"
    assert any(v["reachable_by_attacker"] for v in res.violations)


def test_the_guarded_loop_stays_clean():
    res = _certify(LOOP_OWNER_GUARDED, "LoopOwnerGuarded")
    assert not res.violations


def test_the_array_bound_is_recorded_in_the_report():
    c = next(x for x in scan_source(LOOP_OWNER, "LoopOwner.sol") if x.name == "LoopOwner")
    _target, report = synthesize(c)
    assert any("seeded with 2 elements" in n for n in report.notes)


LEN1_ONLY = """
contract Len1Only {
    address[] holders;
    address public owner;
    constructor() { owner = msg.sender; }
    function rotate() external {
        require(holders.length == 1);
        for (uint i = 0; i < holders.length; i++) { owner = holders[i]; }
    }
}
"""


def test_a_length_one_only_bug_is_found_by_exploring_lengths():
    from blackheart.assurance.certify import certify, certify_array_lengths

    c = next(x for x in scan_source(LEN1_ONLY, "Len1Only.sol") if x.name == "Len1Only")
    plain_target, _ = synthesize(c)
    assert not certify(plain_target, CertifyConfig()).violations  # length 2 misses it
    target, _ = synthesize(c)
    res = certify_array_lengths(target, CertifyConfig())
    assert res.violations, "a length-1-only bug must be found by exploring lengths"
