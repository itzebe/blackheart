"""An ``onlyOwner`` whose OZ base is unvendored is a named-assumption guard, not a gap.

A contract that inherits ``Ownable``/``Ownable2Step`` and guards with ``onlyOwner``
is admin-only, but when the OpenZeppelin base is not vendored the modifier body is
not in the tree, so the guard could not be resolved and every such function read as
an attacker-reachable coverage gap -- which kept the whole contract INCOMPLETE.

The resolution is narrow and named: only ``onlyOwner``, only on an ``Ownable``-family
base, and only when the modifier body is *absent* from the tree. Soundness is pinned
by the negatives: an in-tree no-op ``onlyOwner``, a non-``Ownable`` base, and a
visible unguarded writer of ``_owner`` all leave the function a real gap.
"""

from blackheart.ingest.model_coverage import (
    MODELLED,
    UNMODELLED,
    UNREACHABLE,
    coverage_for_contract,
)
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize


def _coverage(src):
    contract = next(c for c in scan_source(src, "X.sol") if c.kind == "contract")
    target, report = synthesize(contract)
    return coverage_for_contract(contract, report, target)


def _status(cov, name):
    return next(f for f in cov.functions if f.name == name)


def test_onlyowner_on_unvendored_ownable_is_unreachable_not_a_gap():
    # `Ownable2Step` is not defined in the tree (unvendored OZ), so onlyOwner's
    # body is absent; the guard is the base's own `_owner` slot.
    src = """
pragma solidity ^0.8.19;
contract V is Ownable2Step {
    uint256 public value;
    function setValue(uint256 v) external onlyOwner { value = v; }
    function poke() external { value = 1; }
}
"""
    cov = _coverage(src)
    sv = _status(cov, "setValue")
    assert sv.status == UNREACHABLE, sv.reason
    assert sv.reachable is False
    assert "_owner" in sv.reason
    assert "unvendored" in sv.reason
    # the unguarded function is still reachable and modelled
    pk = _status(cov, "poke")
    assert pk.reachable is True and pk.status == MODELLED
    assert cov.complete, cov.render()


def test_in_tree_noop_onlyowner_is_not_assumed():
    # The modifier body IS in the tree and checks nothing, so it is not a guard:
    # the function stays a real, reachable gap (soundness over recall).
    src = """
pragma solidity ^0.8.19;
contract V is Ownable2Step {
    uint256 public value;
    modifier onlyOwner() { _; }
    function setValue(uint256 v) external onlyOwner { value = v; }
}
"""
    cov = _coverage(src)
    sv = _status(cov, "setValue")
    # Not assumed to be a guard: it is a reachable operation the model simulates
    # (so the search can see it is unguarded), never UNREACHABLE.
    assert sv.status != UNREACHABLE
    assert sv.reachable is True


def test_non_ownable_base_is_not_assumed():
    # An `onlyOwner` on a contract that does not inherit an Ownable base is not
    # assumed to be OZ's guard.
    src = """
pragma solidity ^0.8.19;
contract V is SomeOtherBase {
    uint256 public value;
    function setValue(uint256 v) external onlyOwner { value = v; }
}
"""
    cov = _coverage(src)
    sv = _status(cov, "setValue")
    assert sv.status != UNREACHABLE
    assert sv.reachable is True


def test_visible_unguarded_owner_writer_defeats_the_assumption():
    # `_owner` is declared in the tree and an unguarded `initialize` writes it, so
    # an unprivileged actor can become the owner and the onlyOwner guard does not
    # exclude them: the function stays a real gap.
    src = """
pragma solidity ^0.8.19;
contract V is Ownable2Step {
    address _owner;
    uint256 public value;
    function initialize() external { _owner = msg.sender; }
    function setValue(uint256 v) external onlyOwner { value = v; }
}
"""
    cov = _coverage(src)
    sv = _status(cov, "setValue")
    assert sv.status == UNMODELLED, sv.reason
    assert sv.reachable is True
    assert not cov.complete
