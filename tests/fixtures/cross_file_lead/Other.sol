// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract OtherConfig {
    address public owner;
    uint256 public fee;

    constructor() {
        owner = msg.sender;
    }

    /// @notice Only the owner can set the fee.
    function setFee(uint256 next) external {
        require(msg.sender == owner, "not owner");
        fee = next;
    }
}
