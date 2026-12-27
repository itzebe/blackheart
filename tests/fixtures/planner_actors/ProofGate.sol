// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// `claim` accepts only a proof whose first two bytes are `0xdead`: the value it
/// needs is calldata for another function, which a model whose `bytes` parameter
/// is opaque cannot supply. The planner must *name* that wall.
contract ProofGate {
    mapping(address => uint256) public balances;
    uint256 public total;

    function deposit() public payable {
        balances[msg.sender] += msg.value;
        total += msg.value;
    }

    function claim(bytes proof) public {
        if (proof.length < 2) revert();
        if (proof[0] != 0xde || proof[1] != 0xad) revert();
        uint256 amount = balances[msg.sender];
        balances[msg.sender] = 0;
        total -= amount;
        payable(msg.sender).transfer(amount);
    }
}
