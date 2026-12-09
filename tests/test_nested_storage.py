"""Nested struct-mapping writes and chained assignments are modelled, not gaps."""

from __future__ import annotations

from blackheart.ingest import scan_source, synthesize

NESTED = """
pragma solidity 0.8.0;

contract Nested {
    struct User { uint balance; }
    struct Asset {
        mapping(address => User) users;
        mapping(address => mapping(address => uint)) allowance;
        uint reserveBalance;
    }
    mapping(address => Asset) assets;
    uint total;

    function donate(address account, uint amount) external {
        assets[msg.sender].users[account].balance = amount;
        assets[msg.sender].reserveBalance = total = amount;
    }

    function approve(address spender, uint amount) external {
        assets[msg.sender].allowance[msg.sender][spender] += amount;
    }
}
"""


def _target():
    contract = next(c for c in scan_source(NESTED, "Nested.sol")
                    if c.name == "Nested")
    target, _report = synthesize(contract)
    return target


def test_a_nested_struct_mapping_write_is_modelled_and_applied():
    target = _target()
    op = next(o for o in target.op_models() if o.name == "donate")
    assert op.modelled
    state = target.reset()
    target.step(state, "donate", "attacker", {"account": "victim", "amount": 7})
    assert state["assets"]["attacker"]["users"]["victim"]["balance"] == 7


def test_a_chained_assignment_writes_every_target():
    target = _target()
    state = target.reset()
    target.step(state, "donate", "attacker", {"account": "victim", "amount": 7})
    assert state["assets"]["attacker"]["reserveBalance"] == 7
    assert state["total"] == 7


def test_a_mapping_inside_a_struct_mapping_is_modelled_and_applied():
    target = _target()
    op = next(o for o in target.op_models() if o.name == "approve")
    assert op.modelled
    state = target.reset()
    target.step(state, "approve", "attacker",
                {"spender": "victim", "amount": 3})
    assert state["assets"]["attacker"]["allowance"]["attacker"]["victim"] == 3
