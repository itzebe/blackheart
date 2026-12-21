// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

/// The same protocol fee, with the guard on every writer.
contract GuardedConfig {
    address public owner;
    uint256 public feeBps;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    function setFee(uint256 v) external onlyOwner {
        feeBps = v;
    }

    function setFeeUnsafe(uint256 v) external onlyOwner {
        feeBps = v;
    }
}
