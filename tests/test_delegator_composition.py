"""A proxy delegator runs the implementation's code in its own storage.

A Compound-style delegator's body is ``delegateAndReturn()`` -- a stub that
``delegatecall``s ``msg.data`` to an implementation held in an ``address`` slot.
The delegate address is not a declared type, so the callgraph could not resolve
it and the body stayed unmodelled. These tests pin the fix: the delegate is
resolved by the delegator's own identity (the ``<X>Delegator`` -> ``<X>Delegate``
convention, then the unique implementing contract), the forwarder op runs the
implementation's body against the delegator's storage, an ambiguous delegate
fails closed, and the guarded twin does not fire.
"""

from __future__ import annotations

from blackheart.ingest.callgraph import infer_calls
from blackheart.ingest.protocol import build_protocol
from blackheart.ingest.solidity import scan_source

_DELEGATOR = """
pragma solidity ^0.8.20;
contract VaultDelegator {
    mapping(address => uint256) public credit;
    uint256 public total;
    address public implementation;
    function deposit(uint256 a) external { delegateAndReturn(); }
    function withdraw(uint256 a) external { delegateAndReturn(); }
    function delegateAndReturn() private returns (bytes memory) {
        (bool success, ) = implementation.delegatecall(msg.data);
        assembly {
            let p := mload(0x40)
            returndatacopy(p, 0, returndatasize())
            if iszero(success) { revert(p, returndatasize()) }
            return(p, returndatasize())
        }
    }
}
"""

# The delegate credits a deposit, then `withdraw` zeroes the whole credit instead
# of subtracting the amount -- a real over-withdraw the guarded twin forbids.
_VULNERABLE = """
pragma solidity ^0.8.20;
contract VaultDelegate {
    mapping(address => uint256) public credit;
    uint256 public total;
    function deposit(uint256 a) external { credit[msg.sender] += a; total += a; }
    function withdraw(uint256 a) external { credit[msg.sender] = 0; total -= a; }
}
"""

_GUARDED = """
pragma solidity ^0.8.20;
contract VaultDelegateGuarded {
    mapping(address => uint256) public credit;
    uint256 public total;
    function deposit(uint256 a) external { credit[msg.sender] += a; total += a; }
    function withdraw(uint256 a) external {
        require(credit[msg.sender] >= a);
        credit[msg.sender] -= a;
        total -= a;
    }
}
"""

# No ``Delegator`` suffix, so the name convention does not fire and two
# implementations make the delegate ambiguous.
_ROUTER = """
pragma solidity ^0.8.20;
contract VaultRouter {
    mapping(address => uint256) public credit;
    uint256 public total;
    address public implementation;
    function deposit(uint256 a) external { delegateAndReturn(); }
    function withdraw(uint256 a) external { delegateAndReturn(); }
    function delegateAndReturn() private returns (bytes memory) {
        (bool success, ) = implementation.delegatecall(msg.data);
        assembly {
            let p := mload(0x40)
            returndatacopy(p, 0, returndatasize())
            if iszero(success) { revert(p, returndatasize()) }
            return(p, returndatasize())
        }
    }
}
"""


def _contracts(*sources: str):
    out = {}
    for index, source in enumerate(sources):
        for contract in scan_source(source, f"F{index}.sol"):
            out[contract.name] = contract
    return out


def _run(impl: str) -> dict:
    protocol, _ = build_protocol(_contracts(_DELEGATOR, impl), infer_links=True)
    state = protocol.reset()
    protocol.step(state, "VaultDelegator.deposit", "attacker", {"a": 100})
    protocol.step(state, "VaultDelegator.withdraw", "attacker", {"a": 50})
    return state["VaultDelegator"]


def test_the_forwarder_runs_the_implementation_in_the_delegators_storage():
    # Before the fix `VaultDelegator.deposit` was UNMODELLED (its body is a stub),
    # so the deposit changed nothing. Now the implementation's body runs against
    # the delegator's storage: the deposit credits, the vulnerable withdraw zeroes.
    state = _run(_VULNERABLE)
    assert state["credit"]["attacker"] == 0          # the vulnerable over-withdraw
    assert state["total"] == 50


def test_the_guarded_twin_does_not_fire():
    # Same delegation, a guarded implementation: the withdraw subtracts the amount.
    state = _run(_GUARDED)
    assert state["credit"]["attacker"] == 50
    assert state["total"] == 50


def test_the_delegate_resolves_by_the_delegator_name_convention():
    graph = infer_calls(_contracts(_DELEGATOR, _VULNERABLE))
    edges = {(e.caller, e.caller_op, e.callee, e.callee_op)
             for e in graph.edges if e.delegate}
    assert ("VaultDelegator", "withdraw", "VaultDelegate", "withdraw") in edges


def test_an_ambiguous_delegate_fails_closed():
    # Two implementations and no name convention: the delegate cannot be resolved
    # to one contract, so no delegate edge is invented and the forwarder stays a
    # named gap rather than a guessed implementation.
    graph = infer_calls(_contracts(_ROUTER, _VULNERABLE, _GUARDED))
    delegate = [e for e in graph.edges if e.delegate and e.caller == "VaultRouter"]
    assert delegate == []
    gaps = [u for u in graph.unresolved
            if u.get("caller") == "VaultRouter" and u.get("callee_op") == "delegatecall"]
    assert gaps and "candidate implementations" in gaps[0]["reason"]
