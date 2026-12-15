"""Acceptance bar for the construct-aware model-gap profile and the two
constructs it drove this pass: the inherited owner slot and the SafeERC20
library form."""
from blackheart.ingest.model_coverage import coverage_for_contract
from blackheart.ingest.model_gap import (
    classify_statement, profile_coverage, profile_gaps)
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import (
    _rewrite_bare_safe_erc20, normalise_safe_erc20_positional, synthesize)


def _registry(*files):
    out = {}
    for path, text in files:
        for surface in scan_source(text, path):
            out[surface.name] = surface
    return out


def _statement_gaps(contract, tree):
    target, report = synthesize(contract, registry=tree)
    coverage = coverage_for_contract(contract, report, target, tree=tree)
    return [g for g in coverage.gaps if g.get("kind") == "statement"], coverage


def test_classify_named_constructs():
    assert classify_statement("guard: unknown identifier(s) owner") == \
        "unknown-guard-identifier"
    assert classify_statement("safeTransferFrom(myt, a, b, c)") == \
        "safeerc20-library-call"
    assert classify_statement("_mint(to, amount)") == "unresolved-internal-call"
    assert classify_statement("for (i; i < n; i++) {}") == "unbounded-loop"
    assert classify_statement("assembly { x := 1 }") == "inline-assembly"
    assert classify_statement("delete votes[a][b]") == "delete-nested-mapping"
    assert classify_statement("") == "other"


def test_profile_ranks_by_blind_classes_then_frequency():
    gaps = [
        {"kind": "statement", "statement": "_mint(a, b)", "function": "f"},
        {"kind": "statement", "statement": "_burn(a, b)", "function": "f"},
        {"kind": "statement", "statement": "delete m[a]", "function": "f"},
        {"kind": "call", "statement": "ignored"},
    ]
    profile = profile_gaps(gaps)
    assert profile.statement_gaps == 3
    assert profile.gaps[0].construct == "unresolved-internal-call"
    assert profile.gaps[0].count == 2
    assert profile.next_construct == "unresolved-internal-call"


def test_an_unresolved_only_owner_stays_a_gap():
    """``Ownable`` is an unresolved dependency (not scanned), so the guard
    cannot resolve. The operation must fail closed, never fabricate an owner."""
    source = """
pragma solidity ^0.8.0;
contract C is Ownable {
    uint256 public x;
    function f() external onlyOwner { x = 1; }
}
"""
    tree = _registry(("C.sol", source))
    gaps, _ = _statement_gaps(tree["C"], tree)
    assert gaps, "an unresolved onlyOwner must fail closed"


def test_a_base_copy_with_no_base_does_not_fabricate_an_owner():
    """``Up`` uses ``onlyOwner`` but inherits no base that declares it, so it has
    no owner slot. Declaring one would fabricate state; it must stay a gap."""
    source = """
pragma solidity ^0.8.0;
contract Up {
    uint256 public total;
    function upgrade() external onlyOwner { total = 1; }
}
"""
    tree = _registry(("Up.sol", source))
    gaps, _ = _statement_gaps(tree["Up"], tree)
    assert gaps, "an undefined onlyOwner must stay an honest gap"


def test_the_safe_erc20_library_form_rewrites_to_the_token_method():
    source = """
pragma solidity ^0.8.0;
library TokenUtils {
    function safeTransferFrom(address token, address from, address to, uint256 amount) internal {}
}
contract Router {
    function pull(address token, uint256 amount) external {
        TokenUtils.safeTransferFrom(token, msg.sender, address(this), amount);
    }
}
"""
    tree = _registry(("x.sol", source))
    out = normalise_safe_erc20_positional(
        "TokenUtils.safeTransferFrom(token, msg.sender, address(this), amount);",
        tree["Router"], tree)
    assert "TokenUtils.safeTransferFrom" not in out
    assert "token.transferFrom(msg.sender, address(this), amount)" in out


def test_a_bare_safe_transfer_rewrites_to_the_token_method():
    source = """
pragma solidity ^0.8.0;
library TokenUtils {
    function safeTransfer(address token, address to, uint256 amount) internal {}
}
contract Router { function push(address token, uint256 amount) external {} }
"""
    tree = _registry(("x.sol", source))
    out = _rewrite_bare_safe_erc20(
        "safeTransfer(token, msg.sender, amount);",
        tree["Router"], tree, {"token": "address", "amount": "uint256"})
    assert "safeTransfer(" not in out
    assert "token.transfer(msg.sender, amount)" in out


def test_a_guard_whose_owner_is_declared_is_not_a_profile_gap():
    source = """
pragma solidity ^0.8.0;
contract Base {
    address public owner;
    modifier onlyOwner() { require(msg.sender == owner); _; }
}
contract C is Base {
    uint256 public total;
    function f() external onlyOwner { total = 1; }
    function g() external { _mint(msg.sender, 1); }
}
"""
    tree = _registry(("C.sol", source))
    _, coverage = _statement_gaps(tree["C"], tree)
    profile = profile_coverage(coverage)
    assert "unknown-guard-identifier" not in [g.construct for g in profile.gaps]
    # ``_mint`` is undefined in the tree, so it is the honest next construct.
    assert profile.next_construct in ("unresolved-internal-call", "other")
