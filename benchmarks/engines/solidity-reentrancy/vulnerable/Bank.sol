// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title A bank that pays before it debits (BENCH FIXTURE)
/// @notice Written for BLACKHEART's engine benchmark: withdraw sends ether
///         before it lowers the balance, so a caller can re-enter.
contract Bank {
    mapping(address => uint256) public balanceOf;
    uint256 public totalDeposits;

    function deposit() external payable {
        balanceOf[msg.sender] += msg.value;
        totalDeposits += msg.value;
    }

    function withdraw() external {
        uint256 amount = balanceOf[msg.sender];
        require(amount > 0, "nothing to withdraw");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
        balanceOf[msg.sender] = 0;
        totalDeposits -= amount;
    }
}
