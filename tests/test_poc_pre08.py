"""A pre-0.8 target gets a pre-0.8 PoC: the pragma matches the target and the
cheatcode cast is the pre-0.8 form, so the PoC compiles beside the source. A
``^0.8`` PoC importing a ``^0.4`` source fails with "Found incompatible
versions"; Rubixi 2016 is the case that exposed it.
"""
from blackheart.models import AttackStep
from blackheart.pocgen import render_source_poc

PRE_08 = """
pragma solidity ^0.4.15;
contract Bank {
    address public owner;
    function setOwner() external { owner = msg.sender; }
}
"""

STEPS = [AttackStep(index=0, actor="attacker", action="setOwner",
                    params={}, target_contract="Bank")]


def test_a_pre_08_target_gets_a_pre_08_poc():
    candidate = render_source_poc({"Bank.sol": PRE_08}, "Bank", "Bank.sol",
                                  STEPS, "authorization:owner")
    assert candidate.rendered
    assert "pragma solidity ^0.4.15;" in candidate.solidity
    assert "pragma solidity ^0.8.20;" not in candidate.solidity
    assert 'address(uint160(uint256(keccak256("hevm cheat code"))))' in candidate.solidity
    assert "address(bytes20(uint160" not in candidate.solidity


def test_a_08_target_keeps_the_08_poc():
    source = PRE_08.replace("^0.4.15", "^0.8.20")
    candidate = render_source_poc({"Bank.sol": source}, "Bank", "Bank.sol",
                                  STEPS, "authorization:owner")
    assert candidate.rendered
    assert "pragma solidity ^0.8.20;" in candidate.solidity
    assert "address(bytes20(uint160" in candidate.solidity
