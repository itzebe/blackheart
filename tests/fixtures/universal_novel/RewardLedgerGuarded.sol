// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// The guarded twin: the claim clears the record before it pays, so a second
/// claim pays nothing.
contract RewardLedger {
    mapping(address => uint256) public rewards;
    uint256 public totalRewards;

    function fund() external payable {
        rewards[msg.sender] += msg.value;
        totalRewards += msg.value;
    }

    function claim() external {
        uint256 amount = rewards[msg.sender];
        require(amount > 0, "nothing to claim");
        rewards[msg.sender] = 0;
        totalRewards -= amount;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "transfer failed");
    }
}
