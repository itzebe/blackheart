// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// A cached total a record write can outrun: `withdraw` clears the record and
/// leaves the total it is summed into untouched.
contract VulnerableLedger {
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
        deposits[msg.sender] = 0;
    }
}
