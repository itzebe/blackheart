// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// A reward ledger with no scanner signature for its defect: the claim path
/// pays the recorded reward but never clears the record, so the same reward can
/// be claimed again while the contract still holds ether. The flaw is only
/// visible as an accounting relation (ether must cover the claims recorded),
/// which is what the certifier derives and falsifies.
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
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "transfer failed");
        totalRewards -= amount;
    }
}
