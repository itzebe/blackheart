"""A guard delegated to a helper is still a guard.

The failure this file pins down: a modifier whose body is a call to a ``view``
helper (``modifier onlyAdmin { _onlyAdmin(); }``, OpenZeppelin's
``modifier onlyOwner { _checkOwner(); }``) writes no state, so the synthesiser
classified the helper as effect-free and the executor skipped the call. The
``require`` inside it -- the entire check -- vanished, and an ordinary caller
took the admin slot. Measured on Alchemix ``AlchemistCurator``: the model
reported ``authorization:admin`` broken by
``transferAdminOwnerShip(_newAdmin=attacker) -> acceptAdminOwnership()`` while
the source guards the first call with ``onlyAdmin``.

A guard-only helper is executed now, and one the model cannot read fails the
caller closed. The last test proves the search still finds a *genuinely*
unguarded setter, so this is a precision fix, not a blanket refusal.
"""

from __future__ import annotations

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize


def _synthesize(src: str, contract: str):
    contracts = scan_source(src, "T.sol")
    registry = {c.name: c for c in contracts}
    chosen = [c for c in contracts if c.name == contract]
    assert len(chosen) == 1, [c.name for c in contracts]
    return synthesize(chosen[0], registry=registry)


DELEGATED_MODIFIER = """
pragma solidity ^0.8.28;

contract Base {
    address admin;
    uint public x;

    modifier onlyAdmin() {
        _onlyAdmin();
        _;
    }

    function _onlyAdmin() internal view {
        require(msg.sender == admin, "PD");
    }
}

contract Child is Base {
    function setX(uint v) external onlyAdmin {
        x = v;
    }
}
"""

OPENZEPPELIN_ONLY_OWNER = """
pragma solidity ^0.8.28;

contract Ownable {
    address private _owner;

    constructor() {
        _owner = msg.sender;
    }

    function owner() public view returns (address) {
        return _owner;
    }

    modifier onlyOwner() {
        _checkOwner();
        _;
    }

    function _checkOwner() internal view {
        require(owner() == msg.sender, "Ownable: caller is not the owner");
    }

    function transferOwnership(address newOwner) public onlyOwner {
        _owner = newOwner;
    }
}
"""

UNGUARDED_SETTER = """
pragma solidity ^0.8.28;

contract Loose {
    address admin;
    uint public x;

    function setAdmin(address who) external {
        admin = who;
    }

    function setX(uint v) external {
        x = v;
    }
}
"""

PURE_HELPER = """
pragma solidity ^0.8.28;

contract Math {
    uint public x;

    function _double(uint v) internal pure returns (uint) {
        return v * 2;
    }

    function setX(uint v) external {
        x = _double(v);
    }
}
"""


def test_a_guard_delegated_to_a_view_helper_refuses_an_ordinary_caller():
    target, report = _synthesize(DELEGATED_MODIFIER, "Child")
    assert "setX" in report.modelled_ops

    state = target.reset()
    assert target.step(state, "setX", "attacker", {"v": 7}) is False
    assert state.get("x") == 0
    # The guard is stated in the caller's own frame now (``_onlyAdmin``'s body
    # is inlined as the ``require`` it is), so the refusal names the condition
    # and the report carries it -- where before the caller's guard list was
    # empty and only the helper's name appeared in the failure.
    assert "msg.sender == admin" in (target.last_failure or "")
    guarded = next(m for m in target.op_models() if m.name == "setX")
    assert any("msg.sender == admin" in text for text in guarded.guard_text)

    state = target.reset()
    assert target.step(state, "setX", "admin", {"v": 7}) is True
    assert state.get("x") == 7


def test_the_openzeppelin_check_owner_shape_is_enforced():
    target, report = _synthesize(OPENZEPPELIN_ONLY_OWNER, "Ownable")
    assert "transferOwnership" in report.modelled_ops

    state = target.reset()
    assert target.step(state, "transferOwnership", "attacker",
                       {"newOwner": "attacker"}) is False
    assert state.get("_owner") != "attacker"

    state = target.reset()
    state["_owner"] = "admin"
    assert target.step(state, "transferOwnership", "admin",
                       {"newOwner": "newowner"}) is True
    assert state.get("_owner") == "newowner"


def test_an_unguarded_setter_is_still_a_witness():
    target, _report = _synthesize(UNGUARDED_SETTER, "Loose")
    certificate = certify(target, CertifyConfig(max_depth=2, price_findings=False))
    assert certificate.broke is True
    assert any("authorization:admin" in v.get("invariant_id", "")
               for v in certificate.violations)


def test_a_pure_helper_with_no_guard_stays_a_no_op():
    target, report = _synthesize(PURE_HELPER, "Math")
    assert "setX" in report.modelled_ops
    state = target.reset()
    assert target.step(state, "setX", "attacker", {"v": 4}) is True
    assert state.get("x") == 8
