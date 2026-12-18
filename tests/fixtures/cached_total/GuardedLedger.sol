// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// The same shape, with the total moved by the same amount the record loses.
contract GuardedLedger {
    mapping(address => uint256) public deposits;
    uint256 public totalDeposited;

    function deposit(uint256 amount) external {
        require(amount > 0, "zero");
        uint256 next = deposits[msg.sender] + amount;
        totalDeposited = totalDeposited + next - deposits[msg.sender];
        deposits[msg.sender] = next;
    }

    function withdraw() external {
        require(deposits[msg.sender] > 0, "none");
        uint256 next = 0;
        totalDeposited = totalDeposited + next - deposits[msg.sender];
        deposits[msg.sender] = next;
    }
}
