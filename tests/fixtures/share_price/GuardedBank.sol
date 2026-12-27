// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/// The guarded twin: the share the payout settles is burned before the ether
/// leaves, so the ether each remaining share can claim is unchanged.
contract GuardedBank {
    mapping(address => uint256) public balances;
    uint256 public totalSupply;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
        totalSupply += msg.value;
    }

    function withdraw() external {
        uint256 amount = balances[msg.sender];
        balances[msg.sender] = 0;
        totalSupply -= amount;
        payable(msg.sender).transfer(amount);
    }
}
