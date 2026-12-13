"""A direct owner guard makes an unmodelled body unreachable for an attacker."""

from __future__ import annotations

from blackheart.ingest.model_coverage import UNMODELLED, UNREACHABLE, coverage_for_contract
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize

GUARDED = """
contract Guarded {
    address public owner;
    constructor() { owner = msg.sender; }
    function upgrade() external {
        require(msg.sender == owner);
        assembly { let y := 1 }
    }
}
"""

GUARDED_SETTER = """
contract GuardedSetter {
    address public owner;
    constructor() { owner = msg.sender; }
    function setOwner(address o) external { owner = o; }
    function upgrade() external {
        require(msg.sender == owner);
        assembly { let y := 1 }
    }
}
"""

TOKEN_GUARD = """
contract TokenGuard {
    mapping(address => uint256) public balanceOf;
    function upgrade() external {
        require(balanceOf[msg.sender] > 0);
        assembly { let y := 1 }
    }
}
"""


def _status(source: str, name: str, fn: str) -> str:
    contract = next(c for c in scan_source(source, f"{name}.sol") if c.name == name)
    target, report = synthesize(contract)
    cov = coverage_for_contract(contract, report, target)
    return next(f.status for f in cov.functions if f.name == fn)


def test_direct_owner_guard_with_no_writer_is_unreachable():
    assert _status(GUARDED, "Guarded", "upgrade") == UNREACHABLE


def test_direct_owner_guard_with_an_unguarded_setter_stays_a_gap():
    assert _status(GUARDED_SETTER, "GuardedSetter", "upgrade") == UNMODELLED


def test_a_non_owner_guard_stays_a_gap():
    assert _status(TOKEN_GUARD, "TokenGuard", "upgrade") == UNMODELLED


GUARDED_READER = """
contract GuardedReader {
    address public owner;
    constructor() { owner = msg.sender; }
    function getOwner() external view returns (address) { return owner; }
    function upgrade() external {
        require(msg.sender == owner);
        assembly { let y := 1 }
    }
}
"""


def test_a_read_only_mention_of_owner_does_not_block_the_classification():
    # reading `owner` cannot let the attacker satisfy the guard.
    assert _status(GUARDED_READER, "GuardedReader", "upgrade") == UNREACHABLE
