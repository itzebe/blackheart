// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/// A bank that pays a holder's ether back but leaves the share supply intact.
/// Every other holder's share is now backed by less ether: the price falls and
/// the remaining holders absorb the payout.
contract VulnerableBank {
    mapping(address => uint256) public balances;
    uint256 public totalSupply;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
        totalSupply += msg.value;
    }

    function withdraw() external {
        uint256 amount = balances[msg.sender];
        payable(msg.sender).transfer(amount);
        balances[msg.sender] = 0;
        // The supply is not reduced: the ether left is shared by every share.
    }
}
