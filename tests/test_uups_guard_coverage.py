"""A UUPS upgrade guarded through ``_authorizeUpgrade`` is UNREACHABLE, not a gap.

``upgradeTo`` has an assembly body (``_upgradeToAndCallUUPS`` -> ``ERC1967Utils``)
the statement parser rejects, so it is unmodelled. But it is guarded by calling
``_authorizeUpgrade(impl)``, whose modifier is ``onlyOwner``. A whole-statement
call to an owner-guarded internal function makes the caller owner-guarded, so an
unprivileged actor cannot reach it and the unmodelled body is not a coverage gap.

Soundness is pinned by the negatives: a *conditional* guard call, a guard call
inside ``try``/``catch``, an unguarded assembly body, and a call to an unguarded
internal function all stay ``UNMODELLED``.
"""

from blackheart.ingest.model_coverage import (
    MODELLED,
    UNMODELLED,
    UNREACHABLE,
    coverage_for_contract,
)
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize


def _contract(src):
    return next(c for c in scan_source(src, "X.sol") if c.kind == "contract")


def _coverage(src):
    contract = _contract(src)
    target, report = synthesize(contract)
    return coverage_for_contract(contract, report, target)


def _status(cov, name):
    return next(f for f in cov.functions if f.name == name)


_BASE = """
pragma solidity ^0.8.19;
contract V {
    address private _owner;
    uint256 public value;
    constructor() { _owner = msg.sender; }
    function owner() public view returns (address) { return _owner; }
    modifier onlyOwner() { _checkOwner(); _; }
    function _checkOwner() internal view { require(owner() == msg.sender, "x"); }
    function _authorizeUpgrade(address) internal view onlyOwner {}
    function setValue(uint256 v) external { value = v; }
"""


def test_uups_upgrade_via_authorizeUpgrade_is_unreachable_not_a_gap():
    src = _BASE + """
    function upgradeTo(address impl) external {
        _authorizeUpgrade(impl);
        assembly { sstore(0, impl) }
    }
}"""
    cov = _coverage(src)
    up = _status(cov, "upgradeTo")
    assert up.status == UNREACHABLE, up.reason
    assert up.reachable is False
    assert _status(cov, "setValue").status == MODELLED
    assert cov.complete, cov.render()


def test_upgrade_to_and_call_variant_is_also_recognised():
    src = _BASE + """
    function upgradeToAndCall(address impl, bytes calldata data) external payable {
        _authorizeUpgrade(impl);
        assembly { sstore(0, impl) }
        data;
    }
}"""
    cov = _coverage(src)
    up = _status(cov, "upgradeToAndCall")
    assert up.status == UNREACHABLE, up.reason


def test_conditional_guard_call_stays_a_gap():
    # The guard call is inside an `if`, so it does not guard every path: the
    # function stays a real (UNMODELLED) gap -- soundness over recall.
    src = _BASE + """
    function upgradeTo(address impl) external {
        if (impl != address(0)) { _authorizeUpgrade(impl); }
        assembly { sstore(0, impl) }
    }
}"""
    cov = _coverage(src)
    assert _status(cov, "upgradeTo").status == UNMODELLED


def test_guard_call_inside_try_catch_stays_a_gap():
    # A caught revert is not a guard: the call must propagate to guard.
    src = _BASE + """
    function upgradeTo(address impl) external {
        try this._authorizeUpgradeExt(impl) {} catch {}
        assembly { sstore(0, impl) }
    }
    function _authorizeUpgradeExt(address) external onlyOwner {}
}"""
    cov = _coverage(src)
    assert _status(cov, "upgradeTo").status == UNMODELLED


def test_unguarded_assembly_body_stays_a_gap():
    src = _BASE + """
    function upgradeTo(address impl) external {
        assembly { sstore(0, impl) }
    }
}"""
    cov = _coverage(src)
    assert _status(cov, "upgradeTo").status == UNMODELLED


def test_call_to_unguarded_internal_function_stays_a_gap():
    # The called internal function has no owner guard, so the caller is not guarded.
    src = _BASE + """
    function _helper(address) internal view {}
    function upgradeTo(address impl) external {
        _helper(impl);
        assembly { sstore(0, impl) }
    }
}"""
    cov = _coverage(src)
    assert _status(cov, "upgradeTo").status == UNMODELLED
