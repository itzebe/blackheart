// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract SteeredVaultGuarded {
    mapping(address => uint256) public balances;
    uint256 public total;
    // Seeded literals: the deployment the state already carries. The gate needs
    // two arguments moved *together* -- a value at or above the minimum and a
    // clock past an unlock that lies beyond every clock value the declared
    // alphabet carries -- so no one-axis sweep and no diagonal reaches it.
    uint256 public minDeposit = 100;
    uint256 public unlockTime = 50000000;

    function balanceOf(address who) public view returns (uint256) {
        return balances[who];
    }

    function depositFor(address holder) public payable {
        if (msg.value < minDeposit || block.timestamp < unlockTime) revert();
        balances[holder] += msg.value;
        total += msg.value;
    }

    function withdraw() public {
        if (balanceOf(msg.sender) == 0) revert();
        uint256 amount = balances[msg.sender];
        balances[msg.sender] = 0;
        total -= amount;
        payable(msg.sender).transfer(amount);
    }
}
