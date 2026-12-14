"""Sibling access-control asymmetry: a check on one path, missing on the next.

The VeryLazyTech habit applied to contracts. These tests pin the positive case
(an unguarded ``setAdmin`` beside a guarded ``setAdminSafe``) and the soundness
negatives: a guarded twin, only-guarded writers, a self-transfer ``msg.sender``
comparison (a parameter, not a guard), and a non-authority slot are never leads.
"""

from blackheart.ingest.guard_asymmetry import (
    find_contract_asymmetries,
    guard_kind,
    scan_tree,
    written_slots,
)
from blackheart.ingest.solidity import scan_source


def _contract(src):
    return next(c for c in scan_source(src, "X.sol") if c.kind == "contract")


def _leads(src):
    return find_contract_asymmetries(_contract(src))


_VULN = """
pragma solidity ^0.8.19;
contract V {
    address public owner;
    address public admin;
    uint256 public fee;
    constructor() { owner = msg.sender; admin = msg.sender; }
    modifier onlyOwner() { require(msg.sender == owner, "no"); _; }
    function transferOwnership(address n) external onlyOwner { owner = n; }
    function setAdminSafe(address n) external onlyOwner { admin = n; }
    function setAdmin(address n) external { admin = n; }
    function setFeeSafe(uint256 f) external onlyOwner { fee = f; }
    function setFee(uint256 f) external { fee = f; }
}
"""


def test_unguarded_admin_setter_beside_guarded_is_a_lead():
    leads = _leads(_VULN)
    assert len(leads) == 1
    lead = leads[0]
    assert lead.slot == "admin"
    assert lead.guarded == ("setAdminSafe",)
    assert lead.unguarded == ("setAdmin",)
    assert lead.guard_kinds == ("owner",)
    assert "not a finding" in lead.render()


def test_non_authority_slot_is_not_compared():
    # fee has the same shape but is not authority-bearing: no noise.
    leads = _leads(_VULN)
    assert all(lead.slot != "fee" for lead in leads)


def test_guarded_twin_has_no_lead():
    src = _VULN.replace(
        "function setAdmin(address n) external { admin = n; }",
        "function setAdmin(address n) external onlyOwner { admin = n; }",
    )
    assert _leads(src) == []


def test_only_guarded_writers_has_no_lead():
    src = """
pragma solidity ^0.8.19;
contract N {
    address public owner;
    constructor() { owner = msg.sender; }
    modifier onlyOwner() { require(msg.sender == owner, "no"); _; }
    function transferOwnership(address n) external onlyOwner { owner = n; }
}
"""
    assert _leads(src) == []


def test_self_transfer_comparison_is_not_a_guard():
    # require(msg.sender == to) compares to a parameter, not access control.
    src = """
pragma solidity ^0.8.19;
contract P {
    address public owner;
    mapping(address => uint256) public bal;
    constructor() { owner = msg.sender; }
    modifier onlyOwner() { require(msg.sender == owner, "no"); _; }
    function transfer(address to, uint256 a) external { require(msg.sender == to, "self"); bal[to] += a; }
}
"""
    assert _leads(src) == []
    contract = _contract(src)
    transfer = next(f for f in contract.functions if f.name == "transfer")
    assert guard_kind(transfer, contract) is None


def test_role_guard_counts_and_signature_guard_is_recognised():
    src = """
pragma solidity ^0.8.19;
contract R {
    bytes32 public constant MINTER_ROLE = keccak256("MINTER_ROLE");
    address public minter;
    address public admin;
    function setMinterSafe(address m) external { require(hasRole(MINTER_ROLE, msg.sender), "no"); minter = m; }
    function setMinter(address m) external { minter = m; }
}
"""
    leads = _leads(src)
    assert [lead.slot for lead in leads] == ["minter"]
    assert leads[0].guard_kinds == ("role",)


def test_written_slots_distinguishes_comparison_from_assignment():
    src = """
pragma solidity ^0.8.19;
contract W {
    uint256 public a;
    uint256 public b;
    function f(uint256 x) external { if (x == a) { b = x; } a += x; }
}
"""
    contract = _contract(src)
    f = next(fn for fn in contract.functions if fn.name == "f")
    assert written_slots(f, contract) == {"a", "b"}


def test_scan_tree_finds_a_lead_in_a_file(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "V.sol").write_text(_VULN)
    # a harness/test tree is skipped
    (tmp_path / "test").mkdir()
    (tmp_path / "test" / "V.t.sol").write_text(_VULN)
    leads = scan_tree(tmp_path)
    assert len(leads) == 1
    assert leads[0].path == "src/V.sol"
