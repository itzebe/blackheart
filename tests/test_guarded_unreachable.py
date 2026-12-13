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


OZ_INDIRECT = """
contract OzIndirect {
    address internal _owner;
    constructor() { _owner = msg.sender; }
    modifier onlyOwner() { _checkOwner(); _; }
    function _checkOwner() internal view { require(owner() == msg.sender, "no"); }
    function owner() public view returns (address) { return _owner; }
    function upgrade() external onlyOwner { assembly { let y := 1 } }
}
"""

OZ_INDIRECT_TRANSFER = """
contract OzIndirectTransfer {
    address internal _owner;
    constructor() { _owner = msg.sender; }
    modifier onlyOwner() { _checkOwner(); _; }
    function _checkOwner() internal view { require(owner() == msg.sender, "no"); }
    function owner() public view returns (address) { return _owner; }
    function transferOwnership(address n) external onlyOwner { _owner = n; }
    function upgrade() external onlyOwner { assembly { let y := 1 } }
}
"""

OZ_INDIRECT_SETTER = """
contract OzIndirectSetter {
    address internal _owner;
    constructor() { _owner = msg.sender; }
    modifier onlyOwner() { _checkOwner(); _; }
    function _checkOwner() internal view { require(owner() == msg.sender, "no"); }
    function owner() public view returns (address) { return _owner; }
    function setOwner(address n) external { _owner = n; }
    function upgrade() external onlyOwner { assembly { let y := 1 } }
}
"""

OZ_UNRESOLVABLE = """
contract OzUnresolvable {
    mapping(address => bool) internal _owners;
    modifier onlyOwner() { _checkOwner(); _; }
    function _checkOwner() internal view { require(_owners[msg.sender], "no"); }
    function upgrade() external onlyOwner { assembly { let y := 1 } }
}
"""


def test_oz_style_indirect_guard_resolves_to_the_slot():
    assert _status(OZ_INDIRECT, "OzIndirect", "upgrade") == UNREACHABLE


def test_a_guarded_transfer_ownership_does_not_open_the_slot():
    assert _status(OZ_INDIRECT_TRANSFER, "OzIndirectTransfer", "upgrade") == UNREACHABLE


def test_an_unguarded_setter_keeps_the_indirect_case_a_gap():
    assert _status(OZ_INDIRECT_SETTER, "OzIndirectSetter", "upgrade") == UNMODELLED


def test_an_unresolvable_guard_stays_a_gap():
    assert _status(OZ_UNRESOLVABLE, "OzUnresolvable", "upgrade") == UNMODELLED
