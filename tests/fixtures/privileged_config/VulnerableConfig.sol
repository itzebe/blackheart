// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

/// A protocol fee an admin sets, beside a copy of the same setter with the
/// guard left off. An unprivileged caller can move the fee the whole protocol
/// charges -- the ordinary access-control omission.
contract VulnerableConfig {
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

    function setFeeUnsafe(uint256 v) external {
        feeBps = v;
    }
}
